# Security Policy

## Supported Versions

Security fixes are released only for the latest major version:

| Version | Supported          |
| ------- | ------------------ |
| 4.x   | :white_check_mark: |
| <= 3.x   | :x:                |

Versions up to the one that fixed a published advisory are vulnerable and deprecated on NuGet. For instance, CVE-2025-24894 ([GHSA-36h8-r92j-w9vw](https://github.com/italia/spid-aspnetcore/security/advisories/GHSA-36h8-r92j-w9vw)) affects the versions before 3.4.0. Please upgrade to the latest major version: the upgrade steps are in the README.

## Reporting a Vulnerability

If you discover a security vulnerability, please report it to us. We take all security vulnerabilities seriously and will address them promptly.

To report a vulnerability, please follow these steps:

1. **Create a security advisory** on our GitHub repository. You can do this by navigating to the "Security" tab and selecting "Advisories" > "New draft advisory".
2. **Do not disclose** the vulnerability publicly until we have addressed it.
3. **Include** as much information as possible to help us understand and reproduce the issue.

We will acknowledge your report within 48 hours and provide a timeline for fixing the vulnerability.

## Security Updates

We will notify users of security updates through:

- GitHub Releases
- Security advisories on our GitHub repository

## Security Best Practices

To help keep your project secure, we recommend the following best practices:

- Regularly update dependencies to their latest versions.
- Use strong, unique passwords for all accounts.
- Enable two-factor authentication (2FA) where possible.
- Regularly review and audit your code for security issues.

Thank you for helping us keep our project secure!
