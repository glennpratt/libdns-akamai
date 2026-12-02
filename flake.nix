{
  description = "Akamai Edge DNS provider for libdns";

  # The channel tarball is the same nixpkgs as github:NixOS/nixpkgs/nixos-unstable,
  # served from channels.nixos.org.
  inputs.nixpkgs.url = "https://channels.nixos.org/nixos-unstable/nixexprs.tar.xz";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      # Only the files the Go build needs, so editing docs or flake.nix does
      # not invalidate the checks.
      src =
        let
          fs = nixpkgs.lib.fileset;
        in
        fs.toSource {
          root = ./.;
          fileset = fs.unions [
            (fs.fileFilter (f: f.hasExt "go" || f.name == "go.mod" || f.name == "go.sum") ./.)
          ];
        };

      goTests =
        pkgs:
        {
          name,
          modRoot ? ".",
          vendorHash,
        }:
        pkgs.buildGoModule {
          pname = "libdns-akamai-${name}";
          version = self.shortRev or self.dirtyShortRev or "dev";
          inherit src modRoot vendorHash;
          go = pkgs.go;
          env.GOTOOLCHAIN = "local";
          # A library: compile and run the tests, install nothing.
          subPackages = [ "./..." ];
          doCheck = true;
          checkFlags = [ "-race" ];
          installPhase = "touch $out";
        };
    in
    {
      checks = forAllSystems (pkgs: {
        # Unit tests against the in-memory Edge DNS fake.
        unit = goTests pkgs {
          name = "unit";
          vendorHash = "sha256-XXXroTiy8zSl7ioaEsV676bhFMgtU/7Ft4RQ8mO/Rp0=";
        };
        # The libdns provider test suite (nested module), against the same fake.
        libdnstest = goTests pkgs {
          name = "libdnstest";
          modRoot = "libdnstest";
          vendorHash = "sha256-hNLjDvDS3iMUxNvxscOzyx8CHrMPw1/2oYeMESP+tjg=";
        };
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = [
            pkgs.go
            pkgs.gopls
            pkgs.gotools
            pkgs.golangci-lint
          ];
          # Use the Go from nixpkgs; never let `go` download another toolchain.
          GOTOOLCHAIN = "local";
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
