.PHONY: test lab-build lab-test stress-test vm-build vm-test iso-builder release-bin iso-build iso-test clean-lab

CARGO_CACHE_VOL := nulkast-fw-cargo-cache
TARGET_CACHE_VOL := nulkast-fw-target-cache
LAB_IMAGE := nulkast-fw-lab:latest
VM_IMAGE := nulkast-fw-vm:latest
ISOBUILDER_IMAGE := nulkast-fw-isobuilder:latest
SSH_PUBKEY ?= $(HOME)/.ssh/id_ed25519.pub
SSH_PRIVKEY ?= $(HOME)/.ssh/id_ed25519
CONSOLE_PASSWORD ?= nulkast-console

# Layer 1: Pure Rust unit & REST contract tests inside Docker (zero host installs)
test:
	docker run --rm \
		-v $(CURDIR):/src \
		-v $(CARGO_CACHE_VOL):/usr/local/cargo/registry \
		-v $(TARGET_CACHE_VOL):/src/target \
		-w /src \
		rust:1-bookworm \
		cargo test

# Build single-container netns virtual lab image
lab-build:
	docker build -f lab/Dockerfile.lab -t $(LAB_IMAGE) .

# Layer 2: Run full Phase 1-3 real-packet smoke test in isolated netns lab
lab-test: lab-build
	docker run --rm --privileged $(LAB_IMAGE) /usr/local/bin/smoke_test.sh

# Layer 2b: Run adversarial fuzzing, live port-scan burst & kill -9 fail-open stress tests
stress-test: lab-build
	docker run --rm --privileged $(LAB_IMAGE) /usr/local/bin/stress_test.sh

# Layer 3: Build & run Dockerized QEMU/KVM stock Debian 6.x VM for real tc CAKE SQM verification
vm-build: lab-build
	docker build -f lab/Dockerfile.vm -t $(VM_IMAGE) .

vm-test: vm-build
	docker run --rm --device /dev/kvm $(VM_IMAGE) /usr/local/bin/vm_sqm_test.sh

# Phase 5: Build Dockerized ISO builder + extract release binary + build headless Debian 13 ISO
iso-builder:
	docker build -f iso/Dockerfile.isobuilder -t $(ISOBUILDER_IMAGE) .

release-bin: lab-build
	mkdir -p dist
	docker run --rm --entrypoint cat $(LAB_IMAGE) /usr/local/bin/nulkast-fw > dist/nulkast-fw
	chmod +x dist/nulkast-fw

iso-build: iso-builder release-bin
	@test -f "$(SSH_PUBKEY)" || (echo "Missing SSH_PUBKEY=$(SSH_PUBKEY)" >&2; exit 1)
	@ISO_FILE=$$(ls .iso-cache/debian-*-amd64-netinst.iso 2>/dev/null | head -n1); \
	test -n "$$ISO_FILE" || (echo "Missing base Debian ISO in .iso-cache/" >&2; exit 1); \
	docker run --rm \
		-v $(CURDIR):/src \
		-v "$(SSH_PUBKEY):/tmp/ssh_pubkeys.pub:ro" \
		-e CONSOLE_PASSWORD="$(CONSOLE_PASSWORD)" \
		-e WIFI_SSID="$(WIFI_SSID)" \
		-e WIFI_PSK="$(WIFI_PSK)" \
		$(ISOBUILDER_IMAGE) \
		/src/iso/build_iso.sh "/src/$$ISO_FILE" /src/dist/nulkast-fw /tmp/ssh_pubkeys.pub /src/dist/nulkast-fw-debian13-unattended-amd64.iso

# End-to-end automated UEFI install + SSH + NulKast-FW verification in QEMU/KVM
iso-test: iso-builder
	@test -f dist/nulkast-fw-debian13-unattended-amd64.iso || (echo "Run make iso-build first" >&2; exit 1)
	docker run --rm \
		--device /dev/kvm \
		-v $(CURDIR):/src \
		-v "$(SSH_PRIVKEY):/tmp/test_id_ed25519:ro" \
		$(ISOBUILDER_IMAGE) \
		/src/iso/test_iso_qemu.sh /src/dist/nulkast-fw-debian13-unattended-amd64.iso /tmp/test_id_ed25519

# Clean up any leftover containers
clean-lab:
	docker compose -f lab/docker-compose.yml down -v --remove-orphans 2>/dev/null || true
