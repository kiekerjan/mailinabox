#!/bin/bash
# Create/repair the DMARC/TLS report viewer's service mailbox. Also run daily
# from cron for self-healing.
exec bash "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/tools/dmarc_viewer_ensure.sh"
