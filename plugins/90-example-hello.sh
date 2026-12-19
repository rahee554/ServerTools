#!/usr/bin/env bash
# AF-TITLE: Example Plugin
# AF-DESC: Template showing the plugin contract; delete or copy it
# AF-CATEGORY: misc
# AF-ICON: 🧩
# AF-APPLIES: systemd
# AF-TAGS: example
set -uo pipefail
MODULE_NAME="90-example-hello"
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/common.sh"
AF_MODULE="$MODULE_NAME"
print_section_header "Example plugin"
add INFO "Host: $(hostname), OS fact: $(af_fact os)"
af_has docker && add INFO "Docker detected: $(af_fact docker)"
finish_module "$MODULE_NAME" "$STATUS" "Example plugin ran" "$DETAILS"
