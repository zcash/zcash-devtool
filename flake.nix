{
  description = "Build and development environment for zcash-devtool";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      rust-overlay,
    }:
    let
      inherit (nixpkgs) lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems = lib.genAttrs systems;
      pkgsFor = forAllSystems (
        system:
        import nixpkgs {
          inherit system;
          overlays = [ rust-overlay.overlays.default ];
        }
      );
      toolchain = (builtins.fromTOML (builtins.readFile ./rust-toolchain.toml)).toolchain;
      rustFor = pkgs: channel: pkgs.rust-bin.fromRustupToolchain (toolchain // { inherit channel; });
      nativeBuildInputs = pkgs: [ pkgs.pkg-config ];
      buildInputs = pkgs: [ pkgs.sqlite ];
    in
    {
      devShells = forAllSystems (
        system:
        let
          pkgs = pkgsFor.${system};
          mkDevShell =
            channel:
            pkgs.mkShell {
              packages = [ (rustFor pkgs channel) ] ++ nativeBuildInputs pkgs;
              buildInputs = buildInputs pkgs;
            };
        in
        {
          default = mkDevShell toolchain.channel;
          beta = mkDevShell "beta";
          nightly = mkDevShell "nightly";
        }
      );

      packages = forAllSystems (
        system:
        let
          pkgs = pkgsFor.${system};
          rust = rustFor pkgs toolchain.channel;
          rustPlatform = pkgs.makeRustPlatform {
            cargo = rust;
            rustc = rust;
          };
          manifest = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).package;
        in
        {
          default = rustPlatform.buildRustPackage {
            pname = manifest.name;
            inherit (manifest) version;

            src = lib.fileset.toSource {
              root = ./.;
              fileset = lib.fileset.unions [
                ./Cargo.toml
                ./Cargo.lock
                ./src
              ];
            };
            cargoLock = {
              lockFile = ./Cargo.lock;
              # The `[patch.crates-io]` section of Cargo.toml has git dependencies, for which
              # Cargo.lock holds no hash. Remove this option together with that section.
              allowBuiltinFetchGit = true;
            };

            nativeBuildInputs = nativeBuildInputs pkgs;
            buildInputs = buildInputs pkgs;
            doCheck = false;

            meta.mainProgram = manifest.name;
          };
        }
      );

      checks = forAllSystems (
        system:
        let
          package = self.packages.${system}.default;
        in
        {
          build = package;
          test = package.overrideAttrs {
            pname = "zcash-devtool-tests";
            dontBuild = true;
            doCheck = true;
            cargoCheckFeatures = [ "regtest_support" ];
            installPhase = ''
              runHook preInstall
              touch "$out"
              runHook postInstall
            '';
          };
        }
      );

      formatter = forAllSystems (system: pkgsFor.${system}.nixfmt);
    };
}
