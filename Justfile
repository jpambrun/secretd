blood_bin := env_var("HOME") + "/.blood/bin"
install_dir := env_var_or_default("SECRETD_INSTALL_DIR", env_var("HOME") + "/bin")

export PATH := if path_exists(blood_bin + "/blood") == "true" {
    blood_bin + ":" + env_var("PATH")
} else {
    env_var("PATH")
}

check:
    blood check
    blood lint
    blood test

run:
    blood run secretd.main

build:
    mkdir -p build
    blood build --release secretd.main -o build/secretd

install: build
    mkdir -p "{{install_dir}}"
    install -m 755 build/secretd "{{install_dir}}/secretd"
    @echo "Installed secretd to {{install_dir}}/secretd"
