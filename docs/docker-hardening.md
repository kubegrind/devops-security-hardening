# Docker Security Hardening Guide

This guide provides comprehensive security hardening procedures for Docker environments, aligned with CIS Docker Benchmarks, NIST guidelines, and industry best practices.

## Table of Contents

- [Initial Setup](#initial-setup)
- [Host Security](#host-security)
- [Docker Daemon Security](#docker-daemon-security)
- [Container Security](#container-security)
- [Image Security](#image-security)
- [Network Security](#network-security)
- [Runtime Security](#runtime-security)
- [Logging and Monitoring](#logging-and-monitoring)
- [Common Vulnerabilities](#common-vulnerabilities)
- [Testing and Validation](#testing-and-validation)
- [Troubleshooting](#troubleshooting)

## Initial Setup

### Prerequisites
Before applying hardening measures, ensure you have:
- Docker CE/EE 18.06 or later
- Administrative access to Docker host
- Container registry access
- Security scanning tools (Trivy, Clair, etc.)

### Docker Installation Verification
```bash
# Check Docker version
docker --version
docker-compose --version

# Verify Docker daemon status
sudo systemctl status docker

# Check Docker info
docker info
```

## Host Security

### Host OS Hardening
Apply the appropriate OS hardening guide (Linux/Windows) to the Docker host before proceeding.

### Docker User Group Management
```bash
# Create dedicated Docker group
sudo groupadd docker

# Add users to Docker group (avoid adding to root group)
sudo usermod -aG docker $USER

# Remove Docker socket permissions for others
sudo chmod 660 /var/run/docker.sock
sudo chgrp docker /var/run/docker.sock
```

### Kernel Security Features
```bash
# Enable AppArmor/SELinux
sudo apparmor_status  # For Ubuntu
sudo sestatus         # For CentOS/RHEL

# Enable seccomp
docker run --rm -it --security-opt seccomp:unconfined busybox sh

# Enable user namespaces
sudo vi /etc/docker/daemon.json
# Add: "userns-remap": "default"
```

## Docker Daemon Security

### Daemon Configuration
```json
// /etc/docker/daemon.json
{
  "icc": false,
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  },
  "disable-legacy-registry": true,
  "live-restore": true,
  "userland-proxy": false,
  "no-new-privileges": true,
  "selinux-enabled": true
}
```

### TLS Configuration
```bash
# Generate CA private key
openssl genrsa -aes256 -out ca-key.pem 4096

# Generate CA certificate
openssl req -new -x509 -days 365 -key ca-key.pem -sha256 -out ca.pem

# Generate server key
openssl genrsa -out server-key.pem 4096

# Generate server certificate
openssl req -subj "/CN=docker-host" -new -key server-key.pem -out server.csr

# Sign server certificate
openssl x509 -req -days 365 -in server.csr -CA ca.pem -CAkey ca-key.pem -out server-cert.pem

# Configure Docker daemon for TLS
sudo vi /etc/docker/daemon.json
# Add:
# "tls": true,
# "tlscacert": "/path/to/ca.pem",
# "tlscert": "/path/to/server-cert.pem",
# "tlskey": "/path/to/server-key.pem",
# "tlsverify": true
```

## Container Security

### Security Options
```bash
# Run containers with security options
docker run --rm -it \
  --security-opt no-new-privileges \
  --security-opt apparmor=docker-default \
  --cap-drop ALL \
  --cap-add NET_BIND_SERVICE \
  --read-only \
  --tmpfs /tmp \
  busybox sh
```

### Resource Limits
```bash
# Set memory and CPU limits
docker run --rm -it \
  --memory 256m \
  --cpus 0.5 \
  --pids-limit 1024 \
  busybox sh
```

### User Namespace Mapping
```bash
# Configure user namespace remapping
sudo vi /etc/docker/daemon.json
# Add: "userns-remap": "default"

# Create subuid/subgid files
echo "dockremap:165536:65536" | sudo tee -a /etc/subuid
echo "dockremap:165536:65536" | sudo tee -a /etc/subgid
```

## Image Security

### Base Image Selection
```dockerfile
# Use official images from verified publishers
FROM ubuntu:20.04
FROM alpine:latest

# Avoid using :latest tag in production
FROM nginx:1.21-alpine

# Use distroless images for minimal attack surface
FROM gcr.io/distroless/static
```

### Image Vulnerability Scanning
```bash
# Install Trivy scanner
curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin

# Scan image for vulnerabilities
trivy image nginx:1.21-alpine

# Scan with severity filter
trivy image --severity HIGH,CRITICAL nginx:1.21-alpine
```

### Multi-Stage Builds
```dockerfile
# Multi-stage build to reduce final image size
FROM golang:1.19-alpine AS builder
WORKDIR /app
COPY . .
RUN go build -o myapp .

FROM alpine:latest
RUN apk --no-cache add ca-certificates
COPY --from=builder /app/myapp /usr/local/bin/
CMD ["myapp"]
```

## Network Security

### Network Segmentation
```bash
# Create custom networks
docker network create --driver bridge --internal secure-net

# Run containers on specific networks
docker run --rm -d --network secure-net --name web nginx
docker run --rm -d --network secure-net --name app myapp

# Use overlay networks for swarm
docker network create --driver overlay --opt encrypted secure-overlay
```

### Port Management
```bash
# Avoid exposing unnecessary ports
docker run --rm -d -p 127.0.0.1:8080:80 nginx

# Use --publish with specific IP
docker run --rm -d --publish 192.168.1.100:8080:80 nginx
```

### Firewall Integration
```bash
# Configure iptables rules for Docker
sudo iptables -I DOCKER-USER -i eth0 -s 192.168.1.0/24 -j ACCEPT
sudo iptables -I DOCKER-USER -i eth0 -j DROP

# Make iptables rules persistent
sudo apt-get install iptables-persistent
sudo netfilter-persistent save
```

## Runtime Security

### Runtime Threat Detection
```bash
# Use Falco for runtime security monitoring
# Install Falco
curl -fsSL https://falco.org/repo/falco-deb.asc | sudo apt-key add -
echo "deb https://dl.bintray.com/falcosecurity/deb stable main" | sudo tee -a /etc/apt/sources.list.d/falco.list
sudo apt-get update && sudo apt-get install -y falco

# Configure Falco rules
sudo vi /etc/falco/falco_rules.yaml
```

### Container Registry Security
```bash
# Use private registries with authentication
docker login myregistry.com

# Configure registry TLS
sudo vi /etc/docker/daemon.json
# Add:
# "insecure-registries": [],
# "registry-mirrors": ["https://mirror.gcr.io"]
```

## Logging and Monitoring

### Docker Logging Configuration
```bash
# Configure JSON logging with rotation
sudo vi /etc/docker/daemon.json
# Add:
# "log-driver": "json-file",
# "log-opts": {
#   "max-size": "10m",
#   "max-file": "3",
#   "labels": "production_status",
#   "env": "os,customer"
# }
```

### Audit Logging
```bash
# Enable Docker audit logging
sudo auditctl -w /var/lib/docker -k docker
sudo auditctl -w /etc/docker -k docker

# View audit logs
sudo ausearch -k docker
```

### Monitoring Setup
```bash
# Use cAdvisor for container metrics
docker run --rm -d \
  --volume=/:/rootfs:ro \
  --volume=/var/run:/var/run:ro \
  --volume=/sys:/sys:ro \
  --volume=/var/lib/docker/:/var/lib/docker:ro \
  --publish=8080:8080 \
  google/cadvisor:latest
```

## Common Vulnerabilities

### Docker Daemon API Exposure
```bash
# Never expose Docker daemon socket
# Incorrect: docker run -v /var/run/docker.sock:/var/run/docker.sock
# Correct: Use Docker-in-Docker or sibling containers
```

### Privileged Containers
```bash
# Avoid --privileged flag
# Instead use specific capabilities
docker run --rm -it \
  --cap-add SYS_ADMIN \
  --cap-add NET_ADMIN \
  ubuntu bash
```

### Vulnerable Images
```bash
# Regularly scan images
trivy image --exit-code 1 --no-progress myimage:latest

# Use image signing
docker trust sign myimage:latest
```

## Testing and Validation

### Automated Testing Script
```bash
#!/bin/bash
# docker-security-test.sh

echo "=== Docker Security Hardening Validation ==="

# Check Docker daemon configuration
echo "Checking Docker daemon configuration..."
if grep -q '"icc": false' /etc/docker/daemon.json; then
    echo "[PASS] Inter-container communication disabled"
else
    echo "[FAIL] Inter-container communication not disabled"
fi

# Check TLS configuration
echo "Checking TLS configuration..."
if docker info 2>/dev/null | grep -q "TLS"; then
    echo "[PASS] TLS enabled"
else
    echo "[FAIL] TLS not enabled"
fi

# Check running containers security
echo "Checking running containers..."
docker ps --format "table {{.Names}}\t{{.Ports}}\t{{.Status}}" | while read line; do
    if echo "$line" | grep -q "Up"; then
        container_name=$(echo "$line" | awk '{print $1}')
        if docker inspect "$container_name" | grep -q '"Privileged": true'; then
            echo "[FAIL] Container $container_name is privileged"
        else
            echo "[PASS] Container $container_name is not privileged"
        fi
    fi
done

echo "=== Validation Complete ==="
```

### CIS Docker Benchmark Compliance
Use Docker Bench for Security to validate against CIS Docker benchmarks:

```bash
# Run Docker Bench Security
docker run --rm -it \
  --net host \
  --pid host \
  --userns host \
  --cap-add audit_control \
  -e DOCKER_CONTENT_TRUST=$DOCKER_CONTENT_TRUST \
  -v /var/lib:/var/lib \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v /usr/lib/systemd:/usr/lib/systemd \
  -v /etc:/etc \
  docker/docker-bench-security
```

## Troubleshooting

### Common Issues

#### Container Cannot Start
- Check logs: `docker logs <container>`
- Verify image exists: `docker images`
- Check resource limits: `docker stats`

#### Network Connectivity Issues
- Verify network configuration: `docker network ls`
- Check iptables rules: `sudo iptables -L`
- Test connectivity: `docker exec -it <container> ping google.com`

#### TLS Connection Problems
- Verify certificates: `openssl s_client -connect localhost:2376`
- Check daemon configuration
- Ensure client certificates are valid

### Rollback Procedures
```bash
# Stop all containers
docker stop $(docker ps -aq)

# Remove containers
docker rm $(docker ps -aq)

# Remove images (careful!)
docker rmi $(docker images -q)

# Reset daemon configuration
sudo mv /etc/docker/daemon.json /etc/docker/daemon.json.backup
sudo systemctl restart docker
```

### Log Analysis
```bash
# View Docker daemon logs
sudo journalctl -u docker

# View container logs
docker logs <container>

# Monitor Docker events
docker events

# Check audit logs
sudo ausearch -k docker -ts today
```

## References

- [CIS Docker Benchmark](https://www.cisecurity.org/benchmark/docker/)
- [Docker Security Best Practices](https://docs.docker.com/develop/dev-best-practices/security/)
- [NIST SP 800-190 Application Container Security Guide](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-190.pdf)