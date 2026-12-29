"""Shared constants and sample data for PhishGuard X."""

from __future__ import annotations

CATEGORY_DEFINITIONS = {
    "sender_identity_risk": "Sender Identity Risk",
    "message_manipulation_risk": "Message Manipulation Risk",
    "credential_harvesting_risk": "Credential Harvesting Risk",
    "url_risk": "URL Risk",
    "domain_deception_risk": "Domain Deception Risk",
    "brand_impersonation_risk": "Brand Impersonation Risk",
}

SEVERITY_LEVELS = {
    "low": {"label": "Low", "color": "var(--severity-low)"},
    "medium": {"label": "Medium", "color": "var(--severity-medium)"},
    "high": {"label": "High", "color": "var(--severity-high)"},
    "critical": {"label": "Critical", "color": "var(--severity-critical)"},
}

SEVERITY_BANDS = [
    (0, 24, "Low"),
    (25, 49, "Medium"),
    (50, 74, "High"),
    (75, 100, "Critical"),
]

MAX_FIELD_LENGTHS = {
    "sender_display_name": 160,
    "sender_email_address": 254,
    "email_subject": 250,
    "email_body": 15000,
    "urls_text": 4000,
    "displayed_link_text": 400,
    "actual_destination_url": 2048,
    "raw_headers": 12000,
}

URGENCY_PATTERNS = [
    "urgent",
    "immediately",
    "immediate action",
    "action required",
    "urgent response needed",
    "verify immediately",
    "click now",
    "respond now",
    "final notice",
    "time sensitive",
    "within 24 hours",
    "within 48 hours",
    "today",
    "asap",
    "deadline",
]

FEAR_PATTERNS = [
    "account locked",
    "account suspended",
    "unusual sign-in",
    "security alert",
    "payment failed",
    "your access will be revoked",
    "failure to comply",
    "suspicious activity",
    "unauthorized login",
    "service interruption",
    "mailbox will be disabled",
    "avoid suspension",
]

CREDENTIAL_PATTERNS = [
    "confirm identity",
    "verify your account",
    "verify account",
    "password",
    "login credentials",
    "username and password",
    "otp",
    "one-time password",
    "mfa code",
    "two-factor code",
    "security code",
    "authentication code",
]

FINANCIAL_PATTERNS = [
    "bank info",
    "banking information",
    "card number",
    "credit card",
    "direct deposit",
    "payroll update required",
    "tax form",
    "ssn",
    "social security",
    "invoice",
    "refund",
    "payment review",
    "payment failed",
    "wire transfer",
]

SCAMLIKE_PATTERNS = [
    "kindly",
    "do the needful",
    "dear beneficiary",
    "dear valued customer",
    "limited time to respond",
    "for security reasons",
    "keep your account active",
    "confirm now to avoid interruption",
]

SUSPICIOUS_GREETING_PATTERNS = [
    "dear user",
    "dear customer",
    "dear valued customer",
    "dear account holder",
    "hello user",
    "attention employee",
]

AUTHORITY_IMPERSONATION_PATTERNS = [
    "security team",
    "admin team",
    "it helpdesk",
    "it support",
    "payroll department",
    "finance team",
    "human resources",
    "banking support",
]

ATTACHMENT_LURE_PATTERNS = [
    "see attached",
    "attached invoice",
    "attached document",
    "download the attachment",
    "open the attached file",
    "review the attached statement",
]

SUSPICIOUS_SENDER_LOCALPART_KEYWORDS = [
    "secure",
    "verify",
    "support",
    "update",
    "billing",
    "payment",
    "admin",
    "password",
    "reset",
    "alert",
    "notice",
]

SUSPICIOUS_DOMAIN_KEYWORDS = [
    "secure",
    "verify",
    "login",
    "support",
    "update",
    "billing",
    "account",
    "reset",
    "mfa",
    "auth",
]

FREE_EMAIL_PROVIDERS = {
    "gmail.com",
    "outlook.com",
    "hotmail.com",
    "yahoo.com",
    "proton.me",
    "aol.com",
    "icloud.com",
}

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "goo.gl",
    "t.co",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "tiny.one",
    "cutt.ly",
}

SUSPICIOUS_TLDS = {
    "xyz",
    "top",
    "click",
    "zip",
    "country",
    "gq",
    "work",
    "support",
    "rest",
    "shop",
    "live",
    "monster",
}

SUSPICIOUS_URL_KEYWORDS = [
    "login",
    "verify",
    "reset-password",
    "confirm-account",
    "secure-update",
    "validate",
    "unlock",
    "billing",
    "payment-review",
    "account-security",
    "session",
    "portal",
]

REDIRECT_PARAMETERS = {
    "redirect",
    "redir",
    "return",
    "returnurl",
    "continue",
    "next",
    "target",
    "url",
    "dest",
    "destination",
}

AUTH_RESULT_METHODS = ("spf", "dkim", "dmarc")

AUTH_FAILURE_VALUES = {"fail", "softfail", "permerror", "temperror", "none", "neutral"}

HEADER_DISPLAY_LIMIT = 12

BRAND_DOMAINS = {
    "microsoft": {"microsoft.com", "office.com", "office365.com", "outlook.com", "live.com"},
    "google": {"google.com", "gmail.com", "googlemail.com"},
    "paypal": {"paypal.com"},
    "amazon": {"amazon.com", "amazonaws.com"},
    "adobe": {"adobe.com"},
    "okta": {"okta.com"},
    "dropbox": {"dropbox.com"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "chase": {"chase.com", "jpmorganchase.com"},
    "bankofamerica": {"bankofamerica.com"},
    "wellsfargo": {"wellsfargo.com"},
}

TRUST_WORDING = {"secure", "trusted", "official", "safe", "protected", "account", "verify"}

SAMPLE_LIBRARY = {
    "phishing": [
        {
            "id": "phish_microsoft_suspension",
            "label": "Microsoft Account Suspension Alert",
            "sender_display_name": "Microsoft Security Team",
            "sender_email_address": "security-alert@secure-microsoft-login.xyz",
            "email_subject": "URGENT: Microsoft 365 account suspended - verify immediately",
            "email_body": (
                "Dear User,\n\n"
                "We detected unusual sign-in activity on your mailbox. Immediate action is required to keep your "
                "account active. Verify your identity and confirm your password within 24 hours or your access "
                "will be revoked.\n\n"
                "Click now to secure your account and avoid suspension.\n\n"
                "Microsoft Security Team"
            ),
            "urls_text": "http://secure-microsoft-login.xyz/account-security/verify?redirect=https%3A%2F%2Fportal.office.com",
            "displayed_link_text": "https://portal.office.com/secure-message",
            "actual_destination_url": "http://secure-microsoft-login.xyz/account-security/verify?redirect=https%3A%2F%2Fportal.office.com",
            "raw_headers": (
                "Received: from secure-microsoft-login.xyz (198.51.100.24)\n"
                "Reply-To: support@secure-microsoft-login.xyz"
            ),
        },
        {
            "id": "phish_bank_verification",
            "label": "Bank Verification Message",
            "sender_display_name": "Chase Fraud Prevention",
            "sender_email_address": "alerts@chase-verification-support.top",
            "email_subject": "Security Alert: confirm your Chase account now",
            "email_body": (
                "Dear valued customer,\n\n"
                "Your online banking access is temporarily restricted. Confirm your identity, debit card number, "
                "and OTP immediately to prevent account lock. Failure to comply may result in transaction delays."
            ),
            "urls_text": "https://chase-verification-support.top/secure-update/login",
            "displayed_link_text": "Chase Secure Portal",
            "actual_destination_url": "https://chase-verification-support.top/secure-update/login",
            "raw_headers": "",
        },
        {
            "id": "phish_payroll_update",
            "label": "Payroll Direct Deposit Update",
            "sender_display_name": "Payroll Department",
            "sender_email_address": "payroll-updates.hr@gmail.com",
            "email_subject": "Payroll update required before next direct deposit",
            "email_body": (
                "Attention Employee,\n\n"
                "We are migrating the payroll platform. Update your direct deposit and tax form information "
                "today to avoid delayed salary processing. Kindly review the attached payroll update request."
            ),
            "urls_text": "https://payroll-verify-login.work/employee/validate",
            "displayed_link_text": "",
            "actual_destination_url": "",
            "raw_headers": "",
        },
        {
            "id": "phish_package_delivery",
            "label": "Package Delivery Scam",
            "sender_display_name": "DHL Delivery Notice",
            "sender_email_address": "tracking@dhl-delivery-status.click",
            "email_subject": "Final notice: package on hold due to address issue",
            "email_body": (
                "Dear customer,\n\n"
                "Your delivery is on hold. Action required to unlock shipment release. Pay the small redelivery "
                "fee now and confirm your home address immediately."
            ),
            "urls_text": "https://dhl-delivery-status.click/payment-review/confirm-account",
            "displayed_link_text": "Track package",
            "actual_destination_url": "",
            "raw_headers": "",
        },
        {
            "id": "phish_university_warning",
            "label": "University Account Warning",
            "sender_display_name": "University IT Helpdesk",
            "sender_email_address": "helpdesk@uni-portal-mailbox-reset.support",
            "email_subject": "Mailbox quota exceeded - verify immediately",
            "email_body": (
                "Dear Student,\n\n"
                "Your university account has exceeded storage limits and will be disabled today. Confirm your "
                "username, password, and MFA code to keep mailbox access and class notifications active."
            ),
            "urls_text": "https://uni-portal-mailbox-reset.support/account-security/login",
            "displayed_link_text": "Campus Email Portal",
            "actual_destination_url": "",
            "raw_headers": "",
        },
    ],
    "legitimate": [
        {
            "id": "legit_hr_announcement",
            "label": "Legitimate HR Announcement",
            "sender_display_name": "People Operations",
            "sender_email_address": "peopleops@company.com",
            "email_subject": "Updated hybrid work policy and manager resources",
            "email_body": (
                "Hello team,\n\n"
                "Please review the updated hybrid work policy in the employee handbook. No action is required "
                "today. Managers will discuss the changes during next week's staff meeting."
            ),
            "urls_text": "https://intranet.company.com/policies/hybrid-work",
            "displayed_link_text": "Employee handbook",
            "actual_destination_url": "https://intranet.company.com/policies/hybrid-work",
            "raw_headers": "",
        },
        {
            "id": "legit_password_reset",
            "label": "Trusted Password Reset Notification",
            "sender_display_name": "Microsoft Account Team",
            "sender_email_address": "account-security-noreply@microsoft.com",
            "email_subject": "Password reset requested for your Microsoft account",
            "email_body": (
                "Hello,\n\n"
                "A password reset was requested for your Microsoft account. If this was you, finish the process "
                "using the secure Microsoft sign-in page. If not, you can ignore this email."
            ),
            "urls_text": "https://account.microsoft.com/security",
            "displayed_link_text": "Microsoft account security",
            "actual_destination_url": "https://account.microsoft.com/security",
            "raw_headers": "",
        },
        {
            "id": "legit_university_notice",
            "label": "Legitimate University Notice",
            "sender_display_name": "Registrar Office",
            "sender_email_address": "registrar@stateuniversity.edu",
            "email_subject": "Course registration dates for the fall semester",
            "email_body": (
                "Good afternoon,\n\n"
                "Course registration for the fall semester opens on April 4. Please review advising holds in the "
                "student portal before selecting classes."
            ),
            "urls_text": "https://portal.stateuniversity.edu/registration",
            "displayed_link_text": "Student portal",
            "actual_destination_url": "https://portal.stateuniversity.edu/registration",
            "raw_headers": "",
        },
        {
            "id": "legit_it_maintenance",
            "label": "Internal IT Maintenance Notification",
            "sender_display_name": "IT Infrastructure",
            "sender_email_address": "it-ops@company.com",
            "email_subject": "Scheduled VPN maintenance this Saturday",
            "email_body": (
                "Hello everyone,\n\n"
                "The corporate VPN will undergo scheduled maintenance on Saturday between 01:00 and 03:00 ET. "
                "There is no action required from employees."
            ),
            "urls_text": "https://status.company.com/maintenance/vpn-upgrade",
            "displayed_link_text": "Service status page",
            "actual_destination_url": "https://status.company.com/maintenance/vpn-upgrade",
            "raw_headers": "",
        },
    ],
}
