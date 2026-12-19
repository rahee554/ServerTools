# 🚀 artflow-server-tools (`af-tools`) v3.2

> Command: `af-tools`. Start with [AGENTS.md](AGENTS.md) if you are an AI agent. Documentation lives in [docs/](docs/README.md). Quick start: `sudo ./af-tools --security` | `--scan` | menu.
> v3.1 adds mail credibility and spoofing/spam tests (modules 16-17), real DNS/TLS/blacklist/vulnerability checks (05-08),
> exit codes, `--module/--list` CLI, and many robustness fixes - see [docs/AUDIT-2026-11-19.md](docs/AUDIT-2026-11-19.md).

**Beautiful, interactive diagnostic toolkit for mail servers & system security**

*Real-time analysis with stunning terminal interface and intelligent recommendations*

## ✨ What's New in v3.0 Interactive Edition

🎨 **Completely Rewritten Interface**
- **Beautiful Terminal UI**: Stunning interactive interface with emojis and colors
- **Real-time Analysis**: Live results displayed directly in terminal
- **Intelligent Suggestions**: Context-aware recommendations for every finding
- **One-Command Operation**: Single command handles everything interactively
- **No Log Files**: Results shown directly in terminal unless specifically requested

🔧 **Enhanced User Experience**
- **Interactive Menu**: Beautiful menu system with numbered options
- **Quick Check Mode**: Rapid security assessment in under 30 seconds
- **Complete Analysis**: Comprehensive system-wide security audit
- **Individual Modules**: Run specific checks with detailed output
- **Help System**: Built-in guidance and module explanations

## ✨ Features

| Feature | Description |
|---------|-------------|
| **� Modular Analysis** | 12 independent diagnostic modules with specialized focus |
| **📧 Mail Server Diagnostics** | Exim4/Dovecot analysis, queue monitoring, delivery performance |
| **🔒 Security Assessment** | Vulnerability scanning, hardening recommendations |
| **🌐 DNS Validation** | Complete mail DNS record verification (MX/A/SPF/DKIM/DMARC) |
| **📊 Advanced Reporting** | Executive dashboards, technical reports, comparison analysis |
| **🚫 Reputation Monitoring** | Multi-RBL blacklist checking and IP reputation analysis |
| **�️ Ubuntu Security** | Ubuntu-specific security checks and update management |
| **🚫 Intrusion Prevention** | Fail2Ban configuration analysis and optimization |
| **🧠 Smart Recommendations** | Prioritized action items with 30-day improvement plans |

## 📋 Available Modules

| Module | Name | Description |
|--------|------|-------------|
| `01-system-info` | **System Information** | OS, hardware, performance metrics |
| `02-mail-services` | **Mail Services** | Exim4/Dovecot service analysis |
| `03-logs-analysis` | **Mail Logs** | Error detection and log parsing |
| `04-network-analysis` | **Network Config** | Ports, IPs, connectivity analysis |
| `05-dns-checks` | **DNS Configuration** | MX/A/SPF/DKIM/DMARC validation |
| `06-tls-security` | **TLS/SSL Security** | Certificate validation and encryption |
| `07-blacklist-check` | **Reputation Check** | RBL/DNSBL reputation scanning |
| `08-security-vulnerabilities` | **Security Audit** | System vulnerability assessment |
| `09-queue-analysis` | **Queue Analysis** | Enhanced mail queue monitoring |
| `10-ubuntu-services` | **Ubuntu Services** | Ubuntu-specific security and updates |
| `11-fail2ban-analysis` | **Fail2Ban Security** | Intrusion prevention analysis |
| `12-recommendations` | **Smart Recommendations** | Prioritised improvement suggestions |
| `13`-`15` | Enhanced security, mail performance, SSH security | See docs/MODULES.md |
| `16-mail-credibility` | **Mail Credibility** | rDNS/HELO, SPF/DKIM/DMARC alignment, domain reputation |
| `17-mail-spoofing-spam` | **Spoofing & Spam** | Open relay, anti-spoofing policy, filter stack, auth abuse |

## 🛠️ Requirements

### System Requirements
- **Operating System**: Linux (Ubuntu/Debian preferred)
- **Privileges**: Root or sudo access for complete analysis
- **Disk Space**: ~50MB for reports and logs
- **Memory**: Minimum 512MB RAM

### Required Packages
```bash
# Ubuntu/Debian
sudo apt update
sudo apt install dnsutils openssl net-tools systemd coreutils

# Optional but recommended
sudo apt install fail2ban ufw unattended-upgrades
```

## 📦 Installation

Linux only. Requires `bash`, `sed`, `awk`, `dnsutils` and `openssl` for full results.

```bash
git clone git@github.com:rahee554/ServerTools.git artflow-server-tools
cd artflow-server-tools
sudo make install        # copies to /opt/artflow-server-tools and registers global commands
af-tools --help          # `af-tools` and `af-analyzer` are now on PATH
```

Remove the global commands with `sudo make uninstall`. Files stay in `/opt/artflow-server-tools`.
Developers: `make check` (no root) runs syntax and tests. See [CONTRIBUTING.md](CONTRIBUTING.md).

## 🎮 Usage - Simple & Powerful

### 🚀 Quick Start (One Command)
```bash
# Launch beautiful interactive interface
sudo ./af-tools
```

**That's it!** The interactive menu will guide you through everything.

### ⚡ Command Line Options
```bash
# Interactive mode (default - recommended)
sudo ./af-tools

# Quick security check (30 seconds)
sudo ./af-tools --quick

# Complete automated analysis
sudo ./af-tools --auto

# Show help
./af-tools --help
```

### 🎨 What You'll See

When you run `sudo ./af-tools`, you'll get a beautiful interface like this:

```
╔══════════════════════════════════════════════════════════════════════╗
║                                                                      ║
║            🚀 AF Mail & Security Analyzer v3.0                      ║
║                     Interactive Edition                              ║
║                                                                      ║
║      Real-time diagnostics with beautiful interactive reports        ║
║                                                                      ║
╚══════════════════════════════════════════════════════════════════════╝

🌐 Server: mail.example.com
📧 Domain: example.com
⏰ Time: 2025-09-26 22:15:00

✅ System ready: 12/12 modules available

🎯 Choose Your Analysis:

 1) 💻 System Information      - Complete system overview with performance metrics
 2) 📧 Mail Services          - Exim4/Dovecot analysis with security assessment
 3) 📄 Log Analysis           - Mail log parsing with error detection & patterns
 4) 🌐 Network Security       - Port scanning, firewall & connectivity checks
 5) 🔍 DNS Validation         - MX/A/SPF/DKIM/DMARC record verification
 6) 🔒 TLS Security           - SSL certificate validation & encryption analysis
 7) 🚫 Reputation Check       - RBL/DNSBL blacklist scanning & reputation
 8) 🛡️ Security Audit         - Comprehensive security vulnerability assessment
 9) 📮 Queue Monitoring       - Mail queue health with spam detection
10) 🐧 Ubuntu Security        - Ubuntu-specific services & security updates
11) 🚨 Intrusion Prevention   - Fail2ban configuration & active blocks
12) 💡 Smart Suggestions      - AI-powered recommendations & guided fixes

Special Options:
13) 🚀 Run Complete Analysis   - Execute all modules with full report
14) 🔍 Quick System Check      - Run essential security modules only
15) 📊 Show Module Status      - View current session results
16) ❓ Help & Information      - Learn about each module
 0) 👋 Exit                    - Quit the analyzer
```

### 🔍 Analysis Results

Each module provides beautiful, color-coded results with:

- **✅ Success indicators** for healthy components
- **⚠️ Warning symbols** for issues needing attention  
- **❌ Error markers** for critical problems
- **💡 Smart suggestions** with specific next steps
- **🚨 Critical alerts** for immediate security concerns
```
- **Menu-driven interface** for step-by-step analysis
- **Real-time progress** tracking and status updates
- **Immediate results** display after each module

### Automated Mode
```bash
sudo ./af-tools --auto
```
- **Complete analysis** of all modules
- **Automatic report generation** with executive summary
- **Perfect for scripting** and scheduled analysis

### Specific Module Analysis
```bash
# Run individual modules
sudo ./af-tools --module 01-system-info
sudo ./af-tools --module 09-queue-analysis
sudo ./af-tools --module 11-fail2ban-analysis
```

### Report Management
```bash
# Show existing reports
sudo ./af-tools --report

# List available modules
sudo ./af-tools --list

# Quiet mode for scripting
sudo ./af-tools --quiet --auto
```

## 📊 Output Structure

```
/af-studio/
├── af-tools                 # Main orchestrator
├── commands/                  # Individual diagnostic modules
│   ├── 01-system-info.sh
│   ├── 09-queue-analysis.sh
│   ├── 11-fail2ban-analysis.sh
│   └── 12-recommendations.sh
├── lib/                       # Shared libraries
│   ├── common.sh             # Core utilities and functions
│   └── report-generator.sh   # Advanced reporting engine
└── reports/                   # All output and reports
    ├── logs/                 # Detailed execution logs
    ├── summaries/            # Analysis summaries and dashboards
    └── recommendations/      # Action plans and best practices
```

### Report Types

| Report Type | File Pattern | Description |
|-------------|--------------|-------------|
| **Executive Dashboard** | `dashboard-YYYYMMDD-HHMMSS.md` | High-level system health overview |
| **Technical Report** | `technical-report-YYYYMMDD-HHMMSS.md` | Detailed technical findings |
| **Module Results** | `MODULE-YYYYMMDD-HHMMSS.result` | Individual module outcomes |
| **Recommendations** | `recommendations-YYYYMMDD-HHMMSS.md` | Prioritized action items |
| **Execution Logs** | `af-analyzer-YYYYMMDD-HHMMSS.log` | Complete execution logs |

## Security Checks

The analyzer identifies common vulnerabilities:

- 🔴 **Critical**: SSH root login enabled, world-writable sensitive files
- 🟠 **High**: Firewall disabled, many pending updates, permission issues  
- 🟡 **Medium**: Some pending updates, weak configurations
- 🔵 **Info**: Configuration recommendations, best practices

## Mail Server Diagnostics

Comprehensive mail server analysis:

- **Service Health**: Exim4/Dovecot process monitoring
- **Queue Management**: Size analysis, frozen message detection
- **DNS Records**: Complete mail-related DNS validation
- **Authentication**: SASL, authentication log analysis
- **Security**: TLS configuration, certificate validation
- **Reputation**: Multi-RBL checking, IP reputation analysis

## Troubleshooting

### Common Issues

**Permission Denied**
```bash
sudo ./af-tools  # Run with sudo for full access
```

**Missing Dependencies**
```bash
sudo apt install dnsutils openssl net-tools systemd
```

**No Output**
```bash
# Check if running in proper terminal
echo $TERM
# Try without colors
TERM=dumb ./af-tools
```

### Log Analysis

Full diagnostic output is logged to timestamped files:
```bash
# View recent log
sudo tail -f /var/log/af-analyzer-*.log

# Search for specific issues
sudo grep -i "error\|fail\|critical" /var/log/af-analyzer-*.log
```

## Contributing

Contributions welcome! Please submit issues and pull requests on GitHub.

## License

MIT License - see LICENSE file for details.

## Support

For support and updates, visit: https://github.com/example/af-analyzer

---
*AF Mail & Security Analyzer v2.0 - Comprehensive server diagnostics*
