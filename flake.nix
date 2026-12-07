{
  description = "wireguard-go with a CLAT (464XLAT client side)";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      forAllSystems = nixpkgs.lib.genAttrs [
        "aarch64-darwin"
        "x86_64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];
    in
    {
      packages = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.buildGoModule {
            pname = "wireguard-go";
            version = "clat-${self.shortRev or "dirty"}";
            src = self;
            vendorHash = "sha256-sCajxTV26jjlmgmbV4GG6hg9NkLGS773ZbFyKucvuBE=";
            subPackages = [ "." ];
            checkFlags = [ "-skip=TestFormatting" ];
            postInstall = "mv $out/bin/wireguard $out/bin/wireguard-go";
            meta.mainProgram = "wireguard-go";
          };
        }
      );

      devShells = forAllSystems (system: {
        default = nixpkgs.legacyPackages.${system}.mkShell {
          packages = with nixpkgs.legacyPackages.${system}; [
            go
            wireguard-tools
          ];
        };
      });
    };
}
