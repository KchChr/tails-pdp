{ config, pkgs, lib, ... }:

let
  upstreamKernel =
    pkgs.callPackage
      ({ lib, fetchurl, buildLinux, ... }@args:
        buildLinux (args // rec {
          version = "6.16.12";
          modDirVersion = version;
          src = fetchurl {
            url = "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/snapshot/linux-6.16.12.tar.gz";
            hash = "sha256-LyPDCQEfnscTUfo4aWamm9l+Y2btkXAT1/VHHmRD9Us=";
          };
          withRust = true;
          ignoreConfigErrors = false;
          structuredExtraConfig = with lib.kernel; {
            SECURITY = yes;
            SECURITYFS = yes;
            RUST = yes;
            RUST_DEBUG_ASSERTIONS = no;
            RUST_OVERFLOW_CHECKS = yes;
            RUST_BUILD_ASSERT_ALLOW = no;
          };
        }))
      {};

  kernelPackages = pkgs.linuxPackagesFor upstreamKernel;
in {
  imports = [ ./hardware-configuration.nix ];

  boot.kernelPackages = kernelPackages;

  boot.loader.systemd-boot.enable = true;
  boot.loader.efi.canTouchEfiVariables = true;

  # NixOS generates the single lsm= boot parameter from this setting.
  security.lsm = lib.mkForce [ "landlock" "yama" "bpf" ];

  # Ensure OverlayFS is available during stage 1 to avoid "No such device".
  boot.initrd.kernelModules = [ "overlay" ];
  boot.kernelModules = [ "overlay" ];
  boot.initrd.supportedFilesystems = [ "overlay" ];
  boot.supportedFilesystems = [ "overlay" ];

  # Virtio modules, if needed. Usually already set in hardware-configuration.nix.
  # boot.initrd.availableKernelModules = [ "virtio_pci" "virtio_blk" "virtio_scsi" "sd_mod" "sr_mod" ];

  boot.loader.grub.enable = false;

  # Network and hostname
  networking.hostName = "nixos";
  networking.networkmanager.enable = true;

  # German locale and keyboard layout, and local time zone
  i18n.defaultLocale = "de_DE.UTF-8";
  console.keyMap = "de";
  time.timeZone = "Europe/Berlin";
  programs.nix-ld.enable = true;

  # SSH
  services.openssh.enable = true;
  services.openssh.openFirewall = true;
  services.openssh.settings = {
    PermitRootLogin = "no";
    PasswordAuthentication = true;
  };

  # Users
  users.users.root.initialPassword = "password";
  users.users.hntr = {
    isNormalUser = true;
    description = "Admin user";
    extraGroups = [ "wheel" "networkmanager" ];
    initialPassword = "password";
  };
  users.users.demo = {
    isNormalUser = true;
    description = "Demo user";
    extraGroups = [ "wheel" "networkmanager" ];
    initialPassword = "demo";
  };
  security.sudo.enable = true;
  # Allow the demo and privileged tests to run without a password prompt on the dedicated VM.
  security.sudo.extraRules = [
    {
      users = [ "demo" ];
      commands = [
        { command = "ALL"; options = [ "NOPASSWD" ]; }
      ];
    }
  ];

  # Tools for running ./scripts/demo.sh directly without entering a Nix shell manually.
  # The demo script builds missing release binaries in its Nix development environment.
  environment.systemPackages = with pkgs; [
    bashInteractive coreutils gnugrep procps tmux

    # Build and administration tools
    rustc rustfmt clippy rust-analyzer rust-bindgen
    llvmPackages.clang llvmPackages.lld llvmPackages.llvm llvmPackages.libclang
    bc bison flex perl cpio gnumake gcc elfutils libelf ncurses
    util-linux wget file rsync xz zstd python3 gdb binutils nano pahole git parted
    (pkgs.writeShellScriptBin "kernel-rust-check" ''
      set -euo pipefail
      if [ ! -f Makefile ]; then
        echo 'Bitte im Linux-Kernel-Quellverzeichnis ausführen.' >&2
        exit 1
      fi
      if ! make LLVM=1 rustavailable; then
        echo 'RUST_IS_AVAILABLE=false — Toolchain prüfen.' >&2
        exit 1
      fi
      echo 'Toolchain OK: RUST_IS_AVAILABLE=true'
    '')
  ];

  # System-wide variables for rust-src and libclang
  environment.variables = {
    RUST_LIB_SRC = builtins.toString pkgs.rust.packages.stable.rustPlatform.rustLibSrc;
    LIBCLANG_PATH = (builtins.toString pkgs.llvmPackages.libclang) + "/lib";
  };

  # QEMU Guest Agent
  services.qemuGuest.enable = true;

  system.stateVersion = "25.05";
}
