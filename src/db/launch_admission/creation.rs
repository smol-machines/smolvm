//! Creation ownership spans preparation, publication, and failure cleanup.

use super::*;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

/// A creation and its blocking workers share one lifetime. The last worker
/// cleans up before releasing the name; publication requires all workers done.
#[derive(Clone)]
pub struct VmCreationLease(Arc<CreationOwner>);

struct CreationOwner {
    db: SmolvmDb,
    name: String,
    token: String,
    owner: ProcessIdentity,
    data_dir: PathBuf,
    prepared: parking_lot::Mutex<bool>,
    committed: AtomicBool,
}

impl VmCreationLease {
    /// Reserve a new machine before preparing any name-derived state.
    pub fn reserve(db: SmolvmDb, name: &str) -> Result<Self> {
        let token = SmolvmDb::create_reservation_token();
        if !db.reserve_vm_create(name, &token)? {
            return Err(conflict("machine already exists or is being created"));
        }
        let lease = Self::from_reserved(db, name, token)?;
        lease.prepare_directory()?;
        Ok(lease)
    }

    pub(crate) fn from_reserved(db: SmolvmDb, name: &str, token: String) -> Result<Self> {
        let data_dir = db.creation_data_dir(name, &token)?;
        let lease = Self(Arc::new(CreationOwner {
            db,
            name: name.to_owned(),
            token,
            owner: ProcessIdentity::current()?,
            data_dir,
            prepared: parking_lot::Mutex::new(false),
            committed: AtomicBool::new(false),
        }));
        Ok(lease)
    }

    /// Run once in the creator's blocking worker. Adopting ownership itself
    /// does not delete a potentially large abandoned import on an async reactor.
    pub(crate) fn prepare_directory(&self) -> Result<()> {
        let mut prepared = self.0.prepared.lock();
        if !*prepared {
            self.0.cleanup_files()?;
            crate::agent::ensure_vm_dir_at(&self.0.data_dir, self.name())?;
            *prepared = true;
        }
        Ok(())
    }

    /// The name whose preparation this capability owns.
    pub fn name(&self) -> &str {
        &self.0.name
    }

    pub(crate) fn token(&self) -> &str {
        &self.0.token
    }
    pub(crate) fn db(&self) -> &SmolvmDb {
        &self.0.db
    }

    pub(crate) fn ensure_exclusive(&self) -> Result<()> {
        if Arc::strong_count(&self.0) != 1 {
            return Err(conflict("machine preparation workers are still active"));
        }
        self.db().check_creation_owner(self.name(), self.token())
    }

    pub(crate) fn disarm(&self) {
        self.0.committed.store(true, Ordering::Release);
    }

    /// Publish only after every preparation worker has relinquished its clone.
    pub fn commit(&self, record: &VmRecord) -> Result<()> {
        self.ensure_exclusive()?;
        if !self
            .db()
            .commit_reserved_vm(self.name(), self.token(), record)?
        {
            return Err(conflict("machine creation is no longer owned"));
        }
        self.disarm();
        Ok(())
    }

    pub(crate) fn admit_preparation(
        &self,
        paths: &[PathBuf],
    ) -> Result<super::super::transfer_admission::MutationGuard> {
        if resource_path(&crate::agent::vm_data_dir(self.name()))? != self.0.data_dir {
            return Err(conflict(
                "creation state directory changed during preparation",
            ));
        }
        let gate = self.db().admit_startup_mutation(Some(self.name()), paths)?;
        let paths = paths
            .iter()
            .map(|path| resource_path(path))
            .collect::<std::io::Result<Vec<_>>>()?;
        self.db().with_durable_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .db_err("begin creation preparation")?;
            let mut launch = owned_creation(&tx, self.name(), self.token())?;
            refuse_other_owners(&tx, Some(self.name()), &paths, Some(self.token()))?;
            for path in paths {
                if path != launch.storage && !launch.exclusive_paths.contains(&path) {
                    launch.exclusive_paths.push(path);
                }
            }
            tx.execute(
                "UPDATE vm_launch_admission SET data = ?2 WHERE token = ?1",
                params![
                    self.token(),
                    serde_json::to_vec(&launch).db_err("encode creation preparation")?
                ],
            )
            .db_err("extend creation preparation")?;
            tx.commit().db_err("commit creation preparation")
        })?;
        Ok(gate)
    }
}

impl Drop for CreationOwner {
    fn drop(&mut self) {
        if self.owner.pid != std::process::id() as i32 || self.committed.load(Ordering::Acquire) {
            return;
        }
        // A stale capability must never remove a replacement's files. New
        // creators cannot acquire this name until cleanup and release finish.
        if let Err(error) = self.db.check_creation_owner(&self.name, &self.token) {
            tracing::warn!(name = %self.name, %error, "preserving files after loss of creation ownership");
            return;
        }
        if let Err(error) = self.cleanup_files() {
            tracing::warn!(name = %self.name, %error, "could not clean unfinished creation data");
        }
        if let Err(error) = self
            .db
            .release_vm_create_reservation(&self.name, &self.token)
        {
            tracing::warn!(name = %self.name, %error, "could not release creation ownership");
        }
    }
}

impl CreationOwner {
    /// The volumes cloned for a machine that was never published (a restore's
    /// clones, a pack's copies), and the record of them. Their records live
    /// beside the data directory, so removing it alone left the clones in the
    /// store and the record to attach them to the next machine of this name.
    /// A volume the machine was only given stays.
    fn discard_volumes(&self) {
        #[cfg(unix)]
        crate::mighty_volume::discard_branch(&self.data_dir);
    }

    fn cleanup_files(&self) -> Result<()> {
        self.db.check_creation_owner(&self.name, &self.token)?;
        if !self.db.dependent_clones(&self.name)?.is_empty() {
            return Err(conflict("unpublished machine still has dependent clones"));
        }
        let dir = &self.data_dir;
        let metadata = match dir.symlink_metadata() {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // A caller that rolled back by removing the directory still
                // leaves its volumes, recorded beside it.
                self.discard_volumes();
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        };
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(conflict("creation directory is not an owned directory"));
        }
        // A VMM may have run in the directory: its `name` is read without
        // following a link or blocking on a FIFO, and only a name's worth.
        match crate::nofollow::read_file(&dir.join("name"), 64 * 1024) {
            Ok(name) if name == self.name.as_bytes() => {}
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && std::fs::read_dir(dir)?.next().is_none() => {}
            _ => return Err(conflict("creation directory has no matching name binding")),
        }
        self.discard_volumes();
        smolvm_pack::extract::force_detach_layers_volume(&dir.join("pack"));
        // not `std::fs::remove_dir_all`: that VMM chose the depth
        match crate::util::remove_dir_all_flat(dir) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

fn saved_creation(tx: &Transaction<'_>, name: &str, token: &str) -> Result<Option<Launch>> {
    let data: Option<Vec<u8>> = tx
        .query_row(
            "SELECT data FROM vm_launch_admission WHERE token = ?1",
            [token],
            |row| row.get(0),
        )
        .optional()
        .db_err("read creation ownership")?;
    let Some(data) = data else {
        return Ok(None);
    };
    let launch = decode(&data)?;
    if !matches!(&launch.purpose, Purpose::Create { name: owned } if owned == name) {
        return Err(conflict(
            "creation ownership does not match its reservation",
        ));
    }
    Ok(Some(launch))
}

fn owned_creation(tx: &Transaction<'_>, name: &str, token: &str) -> Result<Launch> {
    let reserved: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM vm_create_reservations WHERE name = ?1 AND owner_token = ?2)", params![name, token], |row| row.get(0)).db_err("check creation reservation")?;
    let launch = saved_creation(tx, name, token)?
        .ok_or_else(|| conflict("creation ownership is missing"))?;
    if !reserved || launch.owner != ProcessIdentity::current()? {
        return Err(conflict("creation belongs to another owner"));
    }
    let exists: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM vms WHERE name = ?1)",
            [name],
            |row| row.get(0),
        )
        .db_err("check unpublished creation")?;
    if exists {
        return Err(conflict("creation already has a published machine"));
    }
    Ok(launch)
}

impl SmolvmDb {
    /// Generate an opaque capability, unrelated to clocks or process IDs.
    pub fn create_reservation_token() -> String {
        rand::random::<[u8; 24]>()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    /// Reserve a name and its directory until its exact creating process exits
    /// or explicitly publishes/releases it. A live import never expires by age.
    pub fn reserve_vm_create(&self, name: &str, token: &str) -> Result<bool> {
        self.reserve_vm_create_matching(name, token, None)
    }

    fn reserve_vm_create_matching(
        &self,
        name: &str,
        token: &str,
        expected: Option<&str>,
    ) -> Result<bool> {
        crate::data::validate_vm_name(name, "create machine").map_err(|error| conflict(&error))?;
        if token.is_empty()
            || token.len() > 128
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(conflict("invalid creation capability"));
        }
        let dir = crate::agent::vm_data_dir(name);
        match dir.symlink_metadata() {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(conflict("creation directory cannot be a symlink"))
            }
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
            _ => {}
        }
        let mut paths = vec![resource_path(&dir)?];
        for filename in [
            crate::storage::STORAGE_DISK_FILENAME,
            crate::storage::OVERLAY_DISK_FILENAME,
        ] {
            paths.push(resource_path(
                &crate::agent::resolve_disk_image(&dir, filename).0,
            )?);
        }
        let _gate = self.admit_startup_mutation(Some(name), &paths)?;
        let owner = ProcessIdentity::current()?;
        self.with_durable_conn(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db_err("begin creation ownership")?;
            let prior: Option<(String, i64)> = tx.query_row("SELECT owner_token, owner_pid FROM vm_create_reservations WHERE name = ?1", [name], |row| Ok((row.get(0)?, row.get(1)?))).optional().db_err("read prior creation")?;
            if expected.is_some() && prior.as_ref().map(|(token, _)| token.as_str()) != expected {
                return Ok(false);
            }
            if let Some((prior_token, pid)) = prior {
                let alive = match saved_creation(&tx, name, &prior_token)? {
                    Some(launch) => launch.owner.may_be_alive(),
                    // Legacy reservations have no process start identity: only
                    // definite absence permits recovery, never elapsed time.
                    None => pid > 0 && (pid > i64::from(i32::MAX) || crate::process::is_alive(pid as i32)),
                };
                if alive { return Ok(false); }
                tx.execute("DELETE FROM vm_create_reservations WHERE name = ?1", [name]).db_err("retire dead creation")?;
                remove(&tx, &prior_token)?;
            }
            let exists: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM vms WHERE name = ?1)", [name], |row| row.get(0)).db_err("check creation name")?;
            if exists { return Ok(false); }
            refuse_other_owners(&tx, Some(name), &paths, None)?;
            let launch = Launch { version: 2, owner: owner.clone(), member: None, storage: paths[0].clone(), roots: vec![], child: None, cli_init: false, purpose: Purpose::Create { name: name.to_owned() }, exclusive_paths: paths[1..].to_vec() };
            tx.execute("INSERT INTO vm_launch_admission(token, data) VALUES (?1, ?2)", params![token, serde_json::to_vec(&launch).db_err("encode creation owner")?]).db_err("reserve creation owner")?;
            tx.execute("INSERT INTO vm_create_reservations(name, owner_token, owner_pid, created_at) VALUES (?1, ?2, ?3, ?4)", params![name, token, owner.pid, crate::util::current_timestamp()]).db_err("reserve creation name")?;
            tx.commit().db_err("commit creation ownership")?;
            Ok(true)
        })
    }

    /// Candidates for recovery, never proof on their own: claiming one must
    /// compare its token again in the same transaction that acquires ownership.
    pub(crate) fn abandoned_vm_creations(&self) -> Result<Vec<(String, String)>> {
        self.with_conn(|conn| {
            let tx = conn.transaction().db_err("inspect abandoned creations")?;
            let mut abandoned = Vec::new();
            for (token, launch) in rows(&tx)? {
                if !launch.owner.may_be_alive() {
                    if let Purpose::Create { name } = launch.purpose {
                        abandoned.push((name, token));
                    }
                }
            }
            Ok(abandoned)
        })
    }

    pub(crate) fn recover_vm_creation(
        &self,
        name: &str,
        expected: &str,
    ) -> Result<Option<VmCreationLease>> {
        let token = Self::create_reservation_token();
        if !self.reserve_vm_create_matching(name, &token, Some(expected))? {
            return Ok(None);
        }
        let owner = VmCreationLease::from_reserved(self.clone(), name, token)?;
        owner.prepare_directory()?;
        Ok(Some(owner))
    }

    fn creation_data_dir(&self, name: &str, token: &str) -> Result<PathBuf> {
        self.with_conn(|conn| {
            let tx = conn.transaction().db_err("inspect creation owner")?;
            Ok(owned_creation(&tx, name, token)?.storage)
        })
    }

    fn check_creation_owner(&self, name: &str, token: &str) -> Result<()> {
        self.creation_data_dir(name, token).map(|_| ())
    }

    /// Publish the record and release ownership in one durable transaction.
    pub fn commit_reserved_vm(&self, name: &str, token: &str, record: &VmRecord) -> Result<bool> {
        self.commit_reserved_vm_record(name, token, record)
            .map(|published| published.is_some())
    }

    /// Return the incarnation from the publication transaction, never a later
    /// lookup that could already describe a replacement with the same name.
    pub(crate) fn commit_reserved_vm_record(
        &self,
        name: &str,
        token: &str,
        record: &VmRecord,
    ) -> Result<Option<VmRecord>> {
        if record.name != name {
            return Err(conflict("creation record names another machine"));
        }
        self.with_durable_conn(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db_err("begin creation publication")?;
            let reserved: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM vm_create_reservations WHERE name = ?1 AND owner_token = ?2)", params![name, token], |row| row.get(0)).db_err("check creation token")?;
            if !reserved { return Ok(None); }
            owned_creation(&tx, name, token)?;
            tx.execute("INSERT INTO vms(name, data) VALUES (?1, ?2)", params![name, serde_json::to_vec(record).db_err("encode created machine")?]).db_err("publish created machine")?;
            tx.execute("DELETE FROM vm_create_reservations WHERE name = ?1 AND owner_token = ?2", params![name, token]).db_err("release published creation")?;
            remove(&tx, token)?;
            let published = super::review::read_record(&tx, &self.path.canonicalize()?, name)?
                .ok_or_else(|| Error::vm_not_found(name))?;
            tx.commit().db_err("commit creation publication")?;
            Ok(Some(published))
        }).inspect(|published| { if published.is_some() { self.journal_insert(name, record); } })
    }

    /// Release an uncommitted reservation after its filesystem work is done.
    pub fn release_vm_create_reservation(&self, name: &str, token: &str) -> Result<()> {
        self.with_durable_conn(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).db_err("begin creation release")?;
            let reserved: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM vm_create_reservations WHERE name = ?1 AND owner_token = ?2)", params![name, token], |row| row.get(0)).db_err("check creation release")?;
            if !reserved { return Ok(()); }
            owned_creation(&tx, name, token)?;
            tx.execute("DELETE FROM vm_create_reservations WHERE name = ?1 AND owner_token = ?2", params![name, token]).db_err("release creation reservation")?;
            remove(&tx, token)?;
            tx.commit().db_err("commit creation release")
        })
    }
}

#[cfg(test)]
mod tests;
