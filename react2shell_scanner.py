#!/usr/bin/env python3
"""
React2Shell Vulnerability Scanner (CVE-2025-55182 / CVE-2025-66478)
===================================================================

A security tool to detect the React2Shell vulnerability in React Server Components
and Next.js applications.

DISCLAIMER:
-----------
This tool is provided for AUTHORIZED SECURITY TESTING and EDUCATIONAL PURPOSES ONLY.
Only use this tool on systems you own or have explicit written permission to test.
Unauthorized access to computer systems is illegal.

The author is not responsible for any misuse or damage caused by this tool.

Vulnerability Overview:
-----------------------
- CVE-2025-55182: Critical RCE in React Server Components (CVSS 10.0)
- CVE-2025-66478: Next.js specific variant
- Affects: React 19.x, Next.js 15.x/16.x with App Router
- Impact: Unauthenticated Remote Code Execution

References:
-----------
- https://react2shell.com/
- https://vercel.com/kb/bulletin/react2shell
- https://nvd.nist.gov/vuln/detail/CVE-2025-55182

Author: Security Research Community
Version: 1.0.0
License: MIT
"""

import argparse
import requests
import sys
import json
from urllib.parse import urlparse

# Suppress SSL warnings
requests.packages.urllib3.disable_warnings()

# Version
VERSION = "1.0.0"

# Banner
BANNER = """
╔═══════════════════════════════════════════════════════════════════════╗
║                                                                       ║
║   ██████╗ ███████╗ █████╗  ██████╗████████╗██████╗ ███████╗██╗  ██╗   ║
║   ██╔══██╗██╔════╝██╔══██╗██╔════╝╚══██╔══╝╚════██╗██╔════╝██║  ██║   ║
║   ██████╔╝█████╗  ███████║██║        ██║    █████╔╝███████╗███████║   ║
║   ██╔══██╗██╔══╝  ██╔══██║██║        ██║   ██╔═══╝ ╚════██║██╔══██║   ║
║   ██║  ██║███████╗██║  ██║╚██████╗   ██║   ███████╗███████║██║  ██║   ║
║   ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝ ╚═════╝   ╚═╝   ╚══════╝╚══════╝╚═╝  ╚═╝   ║
║                                                                       ║
║         React2Shell Vulnerability Scanner (CVE-2025-55182)            ║
║                    For Authorized Testing Only                        ║
║                                                                       ║
╚═══════════════════════════════════════════════════════════════════════╝
"""

# Color codes for terminal output
class Colors:
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'
    BOLD = '\033[1m'
    RESET = '\033[0m'


def print_status(message, status="info"):
    """Print formatted status messages"""
    icons = {
        "info": f"{Colors.BLUE}[*]{Colors.RESET}",
        "success": f"{Colors.GREEN}[+]{Colors.RESET}",
        "warning": f"{Colors.YELLOW}[!]{Colors.RESET}",
        "error": f"{Colors.RED}[-]{Colors.RESET}",
        "vuln": f"{Colors.RED}{Colors.BOLD}[VULN]{Colors.RESET}",
        "safe": f"{Colors.GREEN}{Colors.BOLD}[SAFE]{Colors.RESET}",
    }
    print(f"{icons.get(status, icons['info'])} {message}")


class React2ShellScanner:
    """
    Scanner for detecting React2Shell vulnerability (CVE-2025-55182)
    """

    def __init__(self, target_url, timeout=15, verify_ssl=False, verbose=False):
        self.target_url = target_url.rstrip('/')
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.verbose = verbose
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'React2Shell-Scanner/1.0 (Security Research)'
        })

    def _is_nextjs_app(self):
        """Check if target is a Next.js application"""
        try:
            response = self.session.get(
                self.target_url,
                timeout=self.timeout,
                verify=self.verify_ssl
            )

            # Check for Next.js indicators
            indicators = [
                '/_next/' in response.text,
                '__NEXT_DATA__' in response.text,
                'x-powered-by' in response.headers and 'Next' in response.headers.get('x-powered-by', ''),
                '_next/static' in response.text,
            ]

            return any(indicators)

        except requests.exceptions.RequestException:
            return False

    def detect_vulnerability(self):
        """
        Detect if target is vulnerable to React2Shell (CVE-2025-55182)

        This method sends a safe detection payload that triggers an error
        response in vulnerable applications without executing any code.

        Returns:
            dict: Detection results with vulnerability status
        """
        print_status(f"Scanning target: {self.target_url}", "info")

        # First, check if it's a Next.js app
        print_status("Checking if target is a Next.js application...", "info")
        is_nextjs = self._is_nextjs_app()

        if not is_nextjs:
            print_status("Target does not appear to be a Next.js application", "warning")
            print_status("React2Shell affects Next.js 15+ with App Router", "info")
            return {
                "vulnerable": False,
                "reason": "Not a Next.js application",
                "target": self.target_url
            }

        print_status("Next.js application detected", "success")
        print_status("Sending detection payload...", "info")

        # Safe detection payload - triggers error without code execution
        boundary = "----React2ShellDetect"

        detection_payload = f"""{boundary}
Content-Disposition: form-data; name="0"

["$@1"]
{boundary}
Content-Disposition: form-data; name="1"

{{"id":"__proto__","name":"toString","chunks":[]}}
{boundary}--"""

        headers = {
            'Next-Action': 'detect',
            'Content-Type': f'multipart/form-data; boundary={boundary[2:]}'
        }

        try:
            response = self.session.post(
                self.target_url,
                data=detection_payload,
                headers=headers,
                timeout=self.timeout,
                verify=self.verify_ssl
            )

            # Analyze response for vulnerability indicators
            is_500 = response.status_code == 500
            has_digest = 'E{"digest"' in response.text
            has_rsc_content = response.headers.get('content-type', '') == 'text/x-component'

            if self.verbose:
                print_status(f"Response Status: {response.status_code}", "info")
                print_status(f"Content-Type: {response.headers.get('content-type', 'N/A')}", "info")
                print_status(f"Response Body: {response.text[:200]}...", "info")

            # Determine vulnerability status
            if is_500 and has_digest:
                print_status("VULNERABLE - React2Shell (CVE-2025-55182) detected!", "vuln")
                return {
                    "vulnerable": True,
                    "reason": "Vulnerable deserialization path confirmed",
                    "target": self.target_url,
                    "status_code": response.status_code,
                    "evidence": response.text[:100]
                }
            elif response.status_code == 403:
                print_status("Protected by WAF - Vulnerability may exist but is blocked", "warning")
                return {
                    "vulnerable": "unknown",
                    "reason": "WAF protection detected",
                    "target": self.target_url,
                    "status_code": response.status_code
                }
            elif response.status_code == 405:
                print_status("No Server Actions on this endpoint", "safe")
                return {
                    "vulnerable": False,
                    "reason": "No Server Actions enabled",
                    "target": self.target_url,
                    "status_code": response.status_code
                }
            else:
                print_status("Target does not appear to be vulnerable", "safe")
                return {
                    "vulnerable": False,
                    "reason": "No vulnerability indicators found",
                    "target": self.target_url,
                    "status_code": response.status_code
                }

        except requests.exceptions.Timeout:
            print_status("Request timed out", "error")
            return {"vulnerable": "unknown", "reason": "Timeout", "target": self.target_url}
        except requests.exceptions.RequestException as e:
            print_status(f"Request failed: {str(e)}", "error")
            return {"vulnerable": "unknown", "reason": str(e), "target": self.target_url}

    def get_remediation_advice(self):
        """Return remediation advice for vulnerable applications"""
        advice = """
╔═══════════════════════════════════════════════════════════════════════╗
║                        REMEDIATION ADVICE                             ║
╚═══════════════════════════════════════════════════════════════════════╝

1. IMMEDIATE ACTIONS:
   • Upgrade React to version 19.0.1, 19.1.2, or 19.2.1+
   • Upgrade Next.js to the latest patched version:
     - 14.2.35+ (for 14.x)
     - 15.0.5+ (for 15.0.x)
     - 15.1.9+ (for 15.1.x)
     - 15.2.6+ (for 15.2.x)

2. QUICK FIX:
   Run this command in your project directory:
   $ npx fix-react2shell-next

3. AFTER PATCHING:
   • Rotate all secrets and API keys
   • Review logs for suspicious POST requests with 'Next-Action' header
   • Check for unauthorized access or data exfiltration

4. REFERENCES:
   • https://react2shell.com/
   • https://vercel.com/kb/bulletin/react2shell
   • https://nvd.nist.gov/vuln/detail/CVE-2025-55182
"""
        return advice


def scan_single_target(url, timeout=15, verbose=False):
    """Scan a single target URL"""
    scanner = React2ShellScanner(url, timeout=timeout, verbose=verbose)
    result = scanner.detect_vulnerability()

    if result.get("vulnerable") == True:
        print(scanner.get_remediation_advice())

    return result


def scan_multiple_targets(file_path, timeout=15, verbose=False):
    """Scan multiple targets from a file"""
    results = []

    try:
        with open(file_path, 'r') as f:
            targets = [line.strip() for line in f if line.strip() and not line.startswith('#')]
    except FileNotFoundError:
        print_status(f"File not found: {file_path}", "error")
        return results

    print_status(f"Loaded {len(targets)} targets from {file_path}", "info")
    print("-" * 60)

    vulnerable_count = 0

    for i, target in enumerate(targets, 1):
        print(f"\n[{i}/{len(targets)}] Scanning: {target}")
        result = scan_single_target(target, timeout=timeout, verbose=verbose)
        results.append(result)

        if result.get("vulnerable") == True:
            vulnerable_count += 1

    # Summary
    print("\n" + "=" * 60)
    print(f"{Colors.BOLD}SCAN SUMMARY{Colors.RESET}")
    print("=" * 60)
    print(f"Total targets scanned: {len(targets)}")
    print(f"{Colors.RED}Vulnerable: {vulnerable_count}{Colors.RESET}")
    print(f"{Colors.GREEN}Safe: {len(targets) - vulnerable_count}{Colors.RESET}")

    return results


def main():
    parser = argparse.ArgumentParser(
        description='React2Shell Vulnerability Scanner (CVE-2025-55182)',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s -u https://example.com              Scan single target
  %(prog)s -l targets.txt                      Scan multiple targets
  %(prog)s -u https://example.com -v           Verbose output
  %(prog)s -u https://example.com --json       JSON output

For more information: https://react2shell.com/
        """
    )

    # Target options
    target_group = parser.add_mutually_exclusive_group(required=True)
    target_group.add_argument('-u', '--url', help='Target URL to scan')
    target_group.add_argument('-l', '--list', help='File containing list of URLs to scan')

    # Output options
    parser.add_argument('-v', '--verbose', action='store_true', help='Enable verbose output')
    parser.add_argument('--json', action='store_true', help='Output results as JSON')
    parser.add_argument('-o', '--output', help='Save results to file')

    # Connection options
    parser.add_argument('--timeout', type=int, default=15, help='Request timeout in seconds (default: 15)')
    parser.add_argument('-k', '--insecure', action='store_true', help='Skip SSL certificate verification')

    # Other options
    parser.add_argument('--version', action='version', version=f'%(prog)s {VERSION}')
    parser.add_argument('--no-banner', action='store_true', help='Hide the banner')

    args = parser.parse_args()

    # Print banner
    if not args.no_banner and not args.json:
        print(BANNER)

    # Disclaimer
    if not args.json:
        print(f"{Colors.YELLOW}[!] DISCLAIMER: For authorized security testing only.{Colors.RESET}")
        print(f"{Colors.YELLOW}[!] Ensure you have permission to scan the target.{Colors.RESET}\n")

    # Run scan
    if args.url:
        result = scan_single_target(args.url, timeout=args.timeout, verbose=args.verbose)
        results = [result]
    else:
        results = scan_multiple_targets(args.list, timeout=args.timeout, verbose=args.verbose)

    # Output results
    if args.json:
        print(json.dumps(results, indent=2))

    if args.output:
        with open(args.output, 'w') as f:
            json.dump(results, indent=2, fp=f)
        print_status(f"Results saved to {args.output}", "success")

    # Exit code based on findings
    vulnerable_found = any(r.get("vulnerable") == True for r in results)
    sys.exit(1 if vulnerable_found else 0)


if __name__ == '__main__':
    main()
