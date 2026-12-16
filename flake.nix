{
  description = "Ship and run software with isolation by default.";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    {
      self,
      nixpkgs,
      ...
    }:
    let
      forAllSystems =
        function:
        nixpkgs.lib.genAttrs nixpkgs.lib.systems.flakeExposed (
          system: function (nixpkgs.legacyPackages.${system}.extend overlay)
        );

      overlay = final: prev: {
        smolvm = final.callPackage ./nix/smolvm.nix { };
      };
    in
    {
      overlays.default = overlay;

      formatter = forAllSystems (pkgs: pkgs.alejandra);

      packages = forAllSystems (pkgs: {
        smolvm = pkgs.smolvm;
        default = pkgs.smolvm;
      });

      apps = forAllSystems (pkgs: {
        default = {
          type = "app";
          program = "${self.packages.${pkgs.stdenv.hostPlatform.system}.default}/bin/smolvm";
        };
      });

      # Everything `docs/DEVELOPMENT.md` asks for. smolvm links the libkrun and
      # libkrunfw that the checkout ships in `lib/` (Git LFS), which always
      # match the source tree, so the shell builds neither.
      devShells = forAllSystems (pkgs: let
        inherit (pkgs.stdenv.hostPlatform) isLinux isDarwin;
      in {
        default = pkgs.mkShell {
          packages = with pkgs;
            [
              # rustup, not nixpkgs' rustc: it follows rust-toolchain.toml, so the
              # compiler stays the one CI uses however old flake.lock gets.
              rustup
              rust-analyzer
              cargo-make
              pkg-config
              git
              git-lfs
              e2fsprogs
              jq
              curl
              gnutar
              gzip
            ]
            ++ lib.optionals isLinux [
              crun
              util-linux
            ];

          shellHook =
            ''
              root=$(git rev-parse --show-toplevel 2>/dev/null || pwd)
            ''
            + pkgs.lib.optionalString isLinux ''
              if head -c 40 "$root/lib/linux-$(uname -m)/libkrun.so" 2>/dev/null | grep -q git-lfs; then
                echo "smolvm: lib/ holds Git LFS pointers; run 'git lfs pull' before building" >&2
              fi
            ''
            + pkgs.lib.optionalString isDarwin ''
              # macOS has no bundled-library fallback in build.rs, so point the
              # build and the loader at lib/ the way `cargo make` does.
              export LIBKRUN_BUNDLE="''${LIBKRUN_BUNDLE:-$root/lib}"
              export DYLD_LIBRARY_PATH="$root/lib''${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
            '';
        };
      });
    };
}
