# Web Server Security Hardening Guide

This guide provides comprehensive security hardening procedures for web servers (Nginx and Apache), aligned with OWASP guidelines, CIS Benchmarks, and industry best practices.

## Table of Contents

- [Initial Setup](#initial-setup)
- [SSL/TLS Configuration](#ssltls-configuration)
- [Nginx Hardening](#nginx-hardening)
- [Apache Hardening](#apache-hardening)
- [Application Security](#application-security)
- [Access Control](#access-control)
- [Logging and Monitoring](#logging-and-monitoring)
- [Common Vulnerabilities](#common-vulnerabilities)
- [Testing and Validation](#testing-and-validation)
- [Troubleshooting](#troubleshooting)

## Initial Setup

### Prerequisites
Before applying hardening measures, ensure you have:
- Web server installed (Nginx/Apache)
- SSL certificates from trusted CA
- Backup of current configurations
- Security scanning tools (Nikto, OWASP ZAP)

### Server Preparation
```bash
# Update system packages
sudo apt-get update && sudo apt-get upgrade

# Install security tools
sudo apt-get install fail2ban openssl curl

# Create backup of configurations
sudo cp /etc/nginx/nginx.conf /etc/nginx/nginx.conf.backup
sudo cp /etc/apache2/apache2.conf /etc/apache2/apache2.conf.backup
```

## SSL/TLS Configuration

### Certificate Generation
```bash
# Generate private key
openssl genrsa -out server.key 2048

# Generate CSR
openssl req -new -key server.key -out server.csr

# Self-signed certificate (for testing only)
openssl x509 -req -days 365 -in server.csr -signkey server.key -out server.crt

# For production, obtain certificate from Let's Encrypt
sudo apt-get install certbot
sudo certbot certonly --webroot -w /var/www/html -d example.com
```

### SSL Configuration
```bash
# Test SSL configuration
openssl s_client -connect example.com:443 -servername example.com

# Check certificate details
openssl x509 -in server.crt -text -noout

# Verify certificate chain
openssl verify -CAfile ca.crt server.crt
```

## Nginx Hardening

### Core Configuration
```nginx
# /etc/nginx/nginx.conf
user www-data;
worker_processes auto;
worker_rlimit_nofile 65536;

events {
    worker_connections 1024;
    use epoll;
    multi_accept on;
}

http {
    # Security headers
    add_header X-Frame-Options DENY;
    add_header X-Content-Type-Options nosniff;
    add_header X-XSS-Protection "1; mode=block";
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

    # Hide Nginx version
    server_tokens off;

    # Limit request size
    client_max_body_size 10m;
    client_body_timeout 12;
    client_header_timeout 12;
    keepalive_timeout 15;
    send_timeout 10;

    # SSL configuration
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers ECDHE-RSA-AES256-GCM-SHA512:DHE-RSA-AES256-GCM-SHA512:ECDHE-RSA-AES256-GCM-SHA384;
    ssl_prefer_server_ciphers off;
    ssl_session_cache shared:SSL:10m;
    ssl_session_timeout 10m;

    # Disable SSL compression
    gzip off;

    include /etc/nginx/sites-enabled/*;
}
```

### Server Block Configuration
```nginx
# /etc/nginx/sites-available/default
server {
    listen 80;
    server_name example.com;
    return 301 https://$server_name$request_uri;
}

server {
    listen 443 ssl http2;
    server_name example.com;

    ssl_certificate /etc/ssl/certs/server.crt;
    ssl_certificate_key /etc/ssl/private/server.key;

    # Root directory with proper permissions
    root /var/www/html;
    index index.html index.htm;

    # Security location blocks
    location ~ /\. {
        deny all;
        access_log off;
        log_not_found off;
    }

    location ~ \.(env|git|htaccess|htpasswd|ini|log|sh|sql)$ {
        deny all;
        return 404;
    }

    # Rate limiting
    limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
    limit_req zone=api burst=20 nodelay;

    location /api/ {
        limit_req zone=api;
        # API configuration
    }

    # Basic authentication for sensitive areas
    location /admin/ {
        auth_basic "Admin Area";
        auth_basic_user_file /etc/nginx/.htpasswd;
    }
}
```

### ModSecurity Integration
```bash
# Install ModSecurity for Nginx
sudo apt-get install libmodsecurity3 modsecurity-crs

# Enable ModSecurity
sudo vi /etc/nginx/nginx.conf
# Add in http block:
# modsecurity on;
# modsecurity_rules_file /etc/nginx/modsec/main.conf;

# Configure OWASP Core Rule Set
sudo vi /etc/nginx/modsec/main.conf
# Include OWASP rules
# Include /etc/modsecurity/crs-setup.conf
# Include /etc/modsecurity/rules/*.conf
```

## Apache Hardening

### Core Configuration
```apache
# /etc/apache2/apache2.conf
ServerTokens Prod
ServerSignature Off
TraceEnable Off

# Timeout settings
Timeout 60
KeepAliveTimeout 5
MaxKeepAliveRequests 100

# Request limits
LimitRequestBody 10485760
LimitRequestFields 50
LimitRequestFieldSize 4094
LimitRequestLine 4094

# Hide Apache version
ServerTokens Prod

# Disable directory listing
<Directory /var/www/>
    Options -Indexes
    AllowOverride None
    Require all granted
</Directory>
```

### SSL Configuration
```apache
# /etc/apache2/sites-available/default-ssl.conf
<VirtualHost *:443>
    ServerName example.com

    SSLEngine on
    SSLCertificateFile /etc/ssl/certs/server.crt
    SSLCertificateKeyFile /etc/ssl/private/server.key

    # SSL Protocol and Cipher settings
    SSLProtocol all -SSLv2 -SSLv3 -TLSv1 -TLSv1.1
    SSLCipherSuite ECDHE-RSA-AES256-GCM-SHA512:DHE-RSA-AES256-GCM-SHA512:ECDHE-RSA-AES256-GCM-SHA384
    SSLHonorCipherOrder on
    SSLCompression off

    # HSTS
    Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"

    # Security headers
    Header always set X-Frame-Options DENY
    Header always set X-Content-Type-Options nosniff
    Header always set X-XSS-Protection "1; mode=block"

    DocumentRoot /var/www/html
</VirtualHost>
```

### ModSecurity Integration
```bash
# Install ModSecurity for Apache
sudo apt-get install libapache2-mod-security2 modsecurity-crs

# Enable ModSecurity
sudo a2enmod security2
sudo a2enmod headers

# Configure OWASP Core Rule Set
sudo vi /etc/modsecurity/modsecurity.conf
# SecRuleEngine On
# Include /etc/modsecurity/crs-setup.conf
# Include /etc/modsecurity/rules/*.conf
```

## Application Security

### PHP Security (if applicable)
```php
# /etc/php/7.4/apache2/php.ini
# Disable dangerous functions
disable_functions = exec,passthru,shell_exec,system,proc_open,popen,curl_exec,curl_multi_exec,parse_ini_file,show_source

# File upload restrictions
file_uploads = On
upload_max_filesize = 10M
max_file_uploads = 5

# Session security
session.cookie_httponly = 1
session.cookie_secure = 1
session.use_only_cookies = 1
```

### Content Security Policy
```nginx
# Nginx CSP header
add_header Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self' data:; connect-src 'self'; media-src 'none'; object-src 'none'; child-src 'none'; frame-ancestors 'none';" always;
```

```apache
# Apache CSP header
Header always set Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self' data:; connect-src 'self'; media-src 'none'; object-src 'none'; child-src 'none'; frame-ancestors 'none';"
```

## Access Control

### Fail2Ban Configuration
```bash
# /etc/fail2ban/jail.local
[nginx-http-auth]
enabled = true
port = http,https
filter = nginx-http-auth
logpath = /var/log/nginx/error.log
maxretry = 3
bantime = 3600

[nginx-noscript]
enabled = true
port = http,https
filter = nginx-noscript
logpath = /var/log/nginx/access.log
maxretry = 6
bantime = 3600
```

### IP Whitelisting
```nginx
# Nginx IP restriction
location /admin/ {
    allow 192.168.1.0/24;
    allow 10.0.0.0/8;
    deny all;

    # Additional authentication
    auth_basic "Admin Area";
    auth_basic_user_file /etc/nginx/.htpasswd;
}
```

## Logging and Monitoring

### Enhanced Logging
```nginx
# Nginx access log format
log_format main_ext '$remote_addr - $remote_user [$time_local] "$request" '
                    '$status $body_bytes_sent "$http_referer" '
                    '"$http_user_agent" "$http_x_forwarded_for" '
                    '"$host" sn="$server_name" '
                    'rt=$request_time '
                    'ua="$upstream_addr" us="$upstream_status" '
                    'ut="$upstream_response_time" ul="$upstream_response_length" '
                    'cs=$upstream_cache_status';

access_log /var/log/nginx/access.log main_ext;
error_log /var/log/nginx/error.log warn;
```

### Log Rotation
```bash
# /etc/logrotate.d/nginx
/var/log/nginx/*.log {
    daily
    missingok
    rotate 52
    compress
    delaycompress
    notifempty
    create 0644 www-data adm
    postrotate
        [ -f /var/run/nginx.pid ] && kill -USR1 `cat /var/run/nginx.pid`
    endscript
}
```

### Monitoring Setup
```bash
# Install monitoring tools
sudo apt-get install nagios-nrpe-server monitoring-plugins

# Configure Nagios checks
# Check web server status
# Monitor SSL certificate expiration
# Track security events
```

## Common Vulnerabilities

### Heartbleed (OpenSSL)
```bash
# Check OpenSSL version
openssl version

# Update OpenSSL
sudo apt-get install --only-upgrade openssl

# Regenerate certificates after update
```

### POODLE (SSLv3)
```nginx
# Disable SSLv3 in Nginx
ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
```

### Shellshock (Bash)
```bash
# Check Bash version
bash --version

# Update Bash
sudo apt-get install --only-upgrade bash
```

### Log4Shell (Log4j)
```bash
# For Java applications, update Log4j
# Check for vulnerable versions
find /var/www -name "*.jar" -exec grep -l "log4j" {} \;

# Update to Log4j 2.17.0 or later
```

## Testing and Validation

### Automated Testing Script
```bash
#!/bin/bash
# webserver-security-test.sh

echo "=== Web Server Security Hardening Validation ==="

# Check SSL/TLS configuration
echo "Checking SSL/TLS configuration..."
if openssl s_client -connect localhost:443 < /dev/null 2>/dev/null | grep -q "Protocol.*TLSv1.2\|TLSv1.3"; then
    echo "[PASS] TLS 1.2/1.3 enabled"
else
    echo "[FAIL] TLS 1.2/1.3 not properly configured"
fi

# Check security headers
echo "Checking security headers..."
response=$(curl -s -I https://localhost)
if echo "$response" | grep -q "X-Frame-Options"; then
    echo "[PASS] X-Frame-Options header present"
else
    echo "[FAIL] X-Frame-Options header missing"
fi

if echo "$response" | grep -q "Strict-Transport-Security"; then
    echo "[PASS] HSTS header present"
else
    echo "[FAIL] HSTS header missing"
fi

# Check server version hiding
echo "Checking server version hiding..."
if curl -s -I http://localhost | grep -q "Server: nginx\|Server: Apache" | grep -v "nginx/\|Apache/"; then
    echo "[PASS] Server version hidden"
else
    echo "[FAIL] Server version exposed"
fi

# Check directory listing
echo "Checking directory listing..."
if curl -s http://localhost/ | grep -q "Index of"; then
    echo "[FAIL] Directory listing enabled"
else
    echo "[PASS] Directory listing disabled"
fi

echo "=== Validation Complete ==="
```

### Security Scanning
```bash
# Install Nikto web scanner
sudo apt-get install nikto

# Scan web server
nikto -h https://example.com

# OWASP ZAP scanning
# Download and run OWASP ZAP
# Perform automated scan
```

### SSL/TLS Testing
```bash
# Test SSL configuration with SSL Labs
curl -s https://www.ssllabs.com/ssltest/analyze.html?d=example.com

# Use testssl.sh for detailed analysis
git clone https://github.com/drwetter/testssl.sh.git
cd testssl.sh
./testssl.sh example.com
```

## Troubleshooting

### Common Issues

#### SSL Certificate Problems
- Check certificate validity: `openssl x509 -in cert.pem -text`
- Verify certificate chain: `openssl verify -CAfile ca.pem cert.pem`
- Check file permissions: `ls -la /etc/ssl/`

#### 502/504 Errors
- Check backend server status
- Verify proxy configuration
- Review error logs: `tail -f /var/log/nginx/error.log`

#### Performance Issues
- Monitor resource usage: `htop`
- Check connection limits
- Review access logs for attack patterns

### Rollback Procedures
```bash
# Nginx rollback
sudo cp /etc/nginx/nginx.conf.backup /etc/nginx/nginx.conf
sudo nginx -t && sudo systemctl reload nginx

# Apache rollback
sudo cp /etc/apache2/apache2.conf.backup /etc/apache2/apache2.conf
sudo apachectl configtest && sudo systemctl reload apache2

# SSL certificate rollback
sudo cp /etc/ssl/certs/server.crt.backup /etc/ssl/certs/server.crt
sudo cp /etc/ssl/private/server.key.backup /etc/ssl/private/server.key
```

### Log Analysis
```bash
# Analyze access logs for suspicious activity
sudo grep " 404 " /var/log/nginx/access.log | head -20

# Check for brute force attempts
sudo grep "POST /login" /var/log/nginx/access.log | grep " 200 " | wc -l

# Monitor error patterns
sudo tail -f /var/log/nginx/error.log | grep -E "(error|warn|crit)"
```

## References

- [OWASP Web Server Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Web_Server_Security_Cheat_Sheet.html)
- [CIS Apache HTTP Server Benchmark](https://www.cisecurity.org/benchmark/apache_http_server/)
- [Mozilla SSL Configuration Generator](https://ssl-config.mozilla.org/)
- [NIST SP 800-52 Guidelines for TLS](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-52r2.pdf)