#!/usr/bin/env bash

# ============================================================================
# AF Mail & Security Analyzer - Report Generator
# ============================================================================
# Advanced report generation and formatting utilities
# ============================================================================

# Ensure common library is loaded
if [[ -z "${AF_COMMON_LOADED:-}" ]]; then
    source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
fi

# ============================================================================
# Report Templates & Formats
# ============================================================================

# Generate comprehensive HTML report
generate_html_report() {
    local report_file="$1"
    local title="${2:-AF Mail & Security Analysis Report}"
    
    local html_file="${report_file%.md}.html"
    
    cat > "$html_file" << 'EOF'
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AF Mail & Security Analysis Report</title>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; margin: 40px; line-height: 1.6; color: #333; }
        .header { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 30px; border-radius: 10px; margin-bottom: 30px; }
        .header h1 { margin: 0; font-size: 2.5em; }
        .header .subtitle { opacity: 0.9; margin-top: 10px; }
        .status-pass { color: #28a745; font-weight: bold; }
        .status-warn { color: #ffc107; font-weight: bold; }
        .status-fail { color: #dc3545; font-weight: bold; }
        .status-info { color: #17a2b8; font-weight: bold; }
        .section { background: #f8f9fa; border-left: 4px solid #007bff; padding: 20px; margin: 20px 0; border-radius: 5px; }
        .critical { border-left-color: #dc3545; background: #fff5f5; }
        .warning { border-left-color: #ffc107; background: #fffbf0; }
        .success { border-left-color: #28a745; background: #f0fff4; }
        table { width: 100%; border-collapse: collapse; margin: 20px 0; }
        th, td { padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }
        th { background-color: #f2f2f2; font-weight: bold; }
        .metric { display: inline-block; margin: 10px; padding: 15px; background: white; border-radius: 5px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); text-align: center; min-width: 120px; }
        .metric-value { font-size: 2em; font-weight: bold; display: block; }
        .metric-label { font-size: 0.9em; color: #666; }
        pre { background: #f4f4f4; padding: 15px; border-radius: 5px; overflow-x: auto; }
        .footer { margin-top: 50px; padding-top: 20px; border-top: 1px solid #eee; color: #666; text-align: center; }
    </style>
</head>
<body>
EOF

    echo "HTML report template created at: $html_file"
}

# Generate executive dashboard
generate_dashboard() {
    local output_file="$AF_SUMMARIES_DIR/dashboard-${AF_TIMESTAMP}.md"
    
    start_report "$output_file" "Executive Dashboard" "High-level overview of system health and security status"
    
    local total_modules=0
    local passed_modules=0
    local warning_modules=0
    local failed_modules=0
    local critical_issues=0
    
    # Count results
    for result_file in "$AF_SUMMARIES_DIR"/*.result; do
        [[ -f "$result_file" ]] || continue
        
        source "$result_file"
        total_modules=$((total_modules + 1))
        
        case "${STATUS:-}" in
            "PASS") passed_modules=$((passed_modules + 1)) ;;
            "WARN") warning_modules=$((warning_modules + 1)) ;;
            "FAIL") failed_modules=$((failed_modules + 1)) ;;
        esac
        
        if [[ "$MESSAGE" == *"CRITICAL"* ]] || [[ "$DETAILS" == *"CRITICAL"* ]]; then
            critical_issues=$((critical_issues + 1))
        fi
    done
    
    # Generate metrics
    local pass_percentage=0
    [[ $total_modules -gt 0 ]] && pass_percentage=$(( passed_modules * 100 / total_modules ))
    
    add_to_report "$output_file" "System Health Metrics" "
| Metric | Value | Status |
|--------|-------|--------|
| **Total Modules Analyzed** | $total_modules | $(get_status_for_count $total_modules) |
| **Modules Passed** | $passed_modules | $(get_status_for_percentage $pass_percentage) |
| **Modules with Warnings** | $warning_modules | $(get_status_for_count $warning_modules) |
| **Modules Failed** | $failed_modules | $(get_status_for_count $failed_modules) |
| **Critical Issues** | $critical_issues | $(get_critical_status $critical_issues) |
| **Overall Health Score** | ${pass_percentage}% | $(get_status_for_percentage $pass_percentage) |

### System Overview
- **Server:** $(hostname -f)
- **IP Address:** $(get_primary_ipv4)
- **Mail Domain:** $(get_mail_domain)
- **OS:** $(get_ubuntu_info)
- **Analysis Time:** $(get_report_timestamp)
"

    # Generate alerts section
    generate_alerts_section "$output_file"
    
    # Generate recommendations section
    generate_quick_recommendations "$output_file"
    
    echo "$output_file"
}

# Generate detailed technical report
generate_technical_report() {
    local output_file="$AF_SUMMARIES_DIR/technical-report-${AF_TIMESTAMP}.md"
    
    start_report "$output_file" "Technical Analysis Report" "Detailed technical findings and system analysis"
    
    # System Information Section
    add_to_report "$output_file" "System Information" "
- **Hostname:** $(hostname -f)
- **FQDN:** $(hostname -A 2>/dev/null | tr -d ' ' || hostname -f)
- **Kernel:** $(uname -r)
- **Architecture:** $(uname -m)
- **Uptime:** $(uptime -p 2>/dev/null || uptime)
- **Load Average:** $(uptime | awk -F'load average:' '{print $2}' | tr -d ' ')
- **Memory Usage:** $(free -h | awk '/^Mem:/ {printf \"%s/%s (%.1f%%)\", \$3, \$2, \$3/\$2*100}')
- **Disk Usage:** $(df -h / | tail -1 | awk '{printf \"%s/%s (%s)\", \$3, \$2, \$5}')
"

    # Module Results Section
    add_to_report "$output_file" "Module Analysis Results" ""
    
    for result_file in "$AF_SUMMARIES_DIR"/*.result; do
        [[ -f "$result_file" ]] || continue
        
        source "$result_file"
        local status_emoji=$(get_status_emoji "${STATUS:-}")
        
        add_to_report "$output_file" "${MODULE:-Unknown Module}" "
**Status:** $status_emoji ${STATUS:-N/A}  
**Summary:** ${MESSAGE:-No message}  
**Timestamp:** ${TIMESTAMP:-Unknown}

**Details:**
\`\`\`
${DETAILS:-No additional details}
\`\`\`
"
    done
    
    echo "$output_file"
}

# Helper functions for status formatting
get_status_for_count() {
    local count=$1
    if [[ $count -eq 0 ]]; then
        echo "🟢 Good"
    elif [[ $count -le 2 ]]; then
        echo "🟡 Attention"
    else
        echo "🔴 Action Required"
    fi
}

get_status_for_percentage() {
    local percentage=$1
    if [[ $percentage -ge 90 ]]; then
        echo "🟢 Excellent"
    elif [[ $percentage -ge 70 ]]; then
        echo "🟡 Good"
    elif [[ $percentage -ge 50 ]]; then
        echo "🟠 Fair"
    else
        echo "🔴 Poor"
    fi
}

get_critical_status() {
    local count=$1
    if [[ $count -eq 0 ]]; then
        echo "🟢 None"
    elif [[ $count -le 2 ]]; then
        echo "🟠 Some"
    else
        echo "🔴 Many"
    fi
}

get_status_emoji() {
    case "$1" in
        "PASS") echo "🟢" ;;
        "WARN") echo "🟡" ;;
        "FAIL") echo "🔴" ;;
        "INFO") echo "🔵" ;;
        *) echo "⚪" ;;
    esac
}

# Generate alerts section
generate_alerts_section() {
    local report_file="$1"
    local alerts=()
    
    # Scan for critical issues
    for result_file in "$AF_SUMMARIES_DIR"/*.result; do
        [[ -f "$result_file" ]] || continue
        
        source "$result_file"
        
        if [[ "${STATUS:-}" == "FAIL" ]]; then
            alerts+=("🔴 **${MODULE:-Unknown}**: ${MESSAGE:-No message}")
        elif [[ "$MESSAGE" == *"CRITICAL"* ]]; then
            alerts+=("🟠 **${MODULE:-Unknown}**: ${MESSAGE:-No message}")
        fi
    done
    
    if [[ ${#alerts[@]} -gt 0 ]]; then
        local alert_content=""
        printf -v alert_content '%s\n' "${alerts[@]}"
        add_to_report "$report_file" "🚨 Critical Alerts" "$alert_content"
    else
        add_to_report "$report_file" "🚨 Critical Alerts" "✅ No critical alerts at this time."
    fi
}

# Generate quick recommendations
generate_quick_recommendations() {
    local report_file="$1"
    local recommendations=()
    
    # Check for common issues and generate recommendations
    if [[ -f "/proc/version" ]] && grep -qi ubuntu /proc/version; then
        recommendations+=("📦 **Ubuntu Updates**: Run \`sudo apt update && sudo apt upgrade\` regularly")
    fi
    
    recommendations+=("🔒 **Security**: Ensure SSH key authentication and disable password auth")
    recommendations+=("🛡️ **Firewall**: Configure UFW or iptables for network security")
    recommendations+=("📧 **Mail Queue**: Monitor queue size with \`exim4 -bpc\`")
    recommendations+=("📊 **Monitoring**: Set up automated monitoring for key metrics")
    
    local rec_content=""
    printf -v rec_content '%s\n' "${recommendations[@]}"
    add_to_report "$report_file" "💡 Quick Recommendations" "$rec_content"
}

# Generate comparison report (if previous reports exist)
generate_comparison_report() {
    local output_file="$AF_SUMMARIES_DIR/comparison-${AF_TIMESTAMP}.md"
    
    # Find previous dashboard file
    local previous_dashboard=""
    for file in "$AF_SUMMARIES_DIR"/dashboard-*.md; do
        [[ -f "$file" ]] || continue
        if [[ "$file" != *"$AF_TIMESTAMP"* ]]; then
            previous_dashboard="$file"
        fi
    done
    
    if [[ -z "$previous_dashboard" ]]; then
        log_info "No previous report found for comparison"
        return 1
    fi
    
    start_report "$output_file" "Comparison Report" "Changes since last analysis"
    
    add_to_report "$output_file" "Analysis Comparison" "
**Current Analysis:** $(get_report_timestamp)  
**Previous Analysis:** $(stat -c %y "$previous_dashboard" | cut -d' ' -f1,2)

> This feature will be enhanced in future versions to show detailed comparisons.
"
    
    echo "$output_file"
}

# ============================================================================
# Export Functions
# ============================================================================

# Export all reports to different formats
export_all_reports() {
    local export_dir="$AF_REPORTS_DIR/exports-${AF_TIMESTAMP}"
    mkdir -p "$export_dir"
    
    log_info "Exporting reports to: $export_dir"
    
    # Copy markdown files
    cp "$AF_SUMMARIES_DIR"/*.md "$export_dir/" 2>/dev/null || true
    
    # Create archive
    local archive_file="$AF_REPORTS_DIR/af-analysis-${AF_TIMESTAMP}.tar.gz"
    tar -czf "$archive_file" -C "$AF_REPORTS_DIR" "$(basename "$export_dir")" logs summaries recommendations
    
    log_info "Archive created: $archive_file"
    echo "$archive_file"
}

# ============================================================================
# Main Report Generation Function
# ============================================================================

generate_all_reports() {
    log_info "Generating comprehensive reports..."
    
    local dashboard_file
    local technical_file
    local comparison_file
    
    # Generate dashboard
    dashboard_file=$(generate_dashboard)
    log_info "Dashboard generated: $dashboard_file"
    
    # Generate technical report
    technical_file=$(generate_technical_report)
    log_info "Technical report generated: $technical_file"
    
    # Generate comparison if possible
    if comparison_file=$(generate_comparison_report); then
        log_info "Comparison report generated: $comparison_file"
    fi
    
    # Export everything
    local archive_file
    archive_file=$(export_all_reports)
    
    echo -e "\n${GREEN}📊 Reports Generated:${RESET}"
    echo -e "  📋 Dashboard: $dashboard_file"
    echo -e "  🔧 Technical: $technical_file"
    [[ -n "$comparison_file" ]] && echo -e "  📈 Comparison: $comparison_file"
    echo -e "  📦 Archive: $archive_file"
}

# Initialize report generator
log_info "Report Generator library loaded"