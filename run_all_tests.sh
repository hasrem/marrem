#!/bin/bash
echo "=== AOUN CI v2.0 ==="
python3 test_suite_100.py || exit 1
python3 dashboard_waf.py || exit 1
python3 owasp_mapping.py || exit 1
python3 economic_calculator.py || exit 1
python3 compliance_check_v2.py || exit 1
python3 waf_report_v2.py || exit 1
python3 crypto_gcm.py || exit 1
python3 provenance.py || exit 1
echo "=== ALL TESTS PASSED v2.0 ==="
