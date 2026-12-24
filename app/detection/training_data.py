"""Synthetic, clearly-labelled training corpus for the demonstration ML model.

WHY SYNTHETIC
-------------
Public phishing corpora (Nazario, Enron, SpamAssassin, PhishTank dumps) cannot be
redistributed inside this repository and must not be fetched automatically from a
SOC workstation. This generator therefore produces a *labelled synthetic corpus*
so that the training pipeline is real, reproducible and offline.

Any model trained on it is a DEMONSTRATION model: it shows that the pipeline
works end to end. Reported metrics describe performance on synthetic data only
and must not be presented as real-world detection accuracy. Retrain on a vetted
corpus of your organisation's own mail before operational use.
"""
from __future__ import annotations

import random
from email.message import EmailMessage
from email.utils import format_datetime, make_msgid
from typing import Dict, List, Tuple

from app.utils.timestamps import utc_now

# RFC 2606 / RFC 5737 safe values only - no real malicious infrastructure.
PHISH_DOMAINS = [
    "account-verify.example", "secure-login.example.net", "micros0ft-support.example",
    "paypa1-billing.example", "office365-alert.example.org", "hr-payroll.example",
    "dhl-tracking.example.net", "amaz0n-refund.example", "verify-mailbox.example.org",
    "it-helpdesk-portal.example", "docusign-review.example.net", "netflix-billing.example",
]
LEGIT_DOMAINS = [
    "example.com", "corp.example.com", "mail.example.org", "team.example.net",
    "billing.example.com", "notifications.example.org", "hr.example.com",
]
PHISH_SUBJECTS = [
    "URGENT: Your password expires in 24 hours",
    "Action Required: Verify your account immediately",
    "Your mailbox has been suspended",
    "Final Notice: Unusual sign-in activity detected",
    "Invoice #{num} is overdue - immediate payment required",
    "Security Alert: Unauthorized access to your account",
    "Your account will be closed within 24 hours",
    "Re: Payment confirmation needed urgently",
    "IT Helpdesk: Mandatory password reset today",
    "Your package could not be delivered - confirm details",
    "Payroll update: confirm your bank details now",
    "DocuSign: Document awaiting your signature (expires today)",
]
LEGIT_SUBJECTS = [
    "Weekly team meeting notes",
    "Q{num} budget review - draft attached",
    "Re: Project timeline update",
    "Lunch and learn session on Thursday",
    "Your monthly statement is ready",
    "Welcome to the team",
    "Reminder: performance review scheduled",
    "Office network maintenance this weekend",
    "Conference registration confirmed",
    "Updated holiday calendar",
    "Minutes from the planning workshop",
    "New starter induction schedule",
]
PHISH_BODY_BLOCKS = [
    "We detected unusual activity on your account. Verify your password immediately or your access will be suspended.",
    "Your mailbox storage is full and your account will be disabled within 24 hours. Click here to verify your account.",
    "Dear Customer, failure to confirm your identity will result in permanent account closure. Sign in now to continue.",
    "This is your final notice. Confirm your credentials within 12 hours to avoid termination of service.",
    "Our records show an unauthorized login attempt. Please re-authenticate using the secure portal below.",
    "An invoice is attached. Open the attachment and enable editing to view the payment details.",
    "Urgent: update your bank details before the next payroll run or your salary payment will be delayed.",
    "I am currently travelling and cannot be reached by phone. Please process this wire transfer today and do not discuss it with anyone else.",
    "Your session has expired. Re-enter your password to restore access to the service.",
    "Click the link below to unlock your account. This link expires in 30 minutes.",
]
LEGIT_BODY_BLOCKS = [
    "Hi team, attaching the notes from this morning's planning session. Let me know if I missed anything.",
    "Thanks for the update. I have reviewed the draft and left a few comments in the shared document.",
    "Reminder that the office network will be unavailable on Saturday between 08:00 and 12:00 for scheduled maintenance.",
    "Please find the agenda for next week's review below. Happy to move the slot if it clashes with anything.",
    "Your monthly statement is now available in the customer portal. No action is required.",
    "Welcome aboard. Your laptop is ready for collection from the IT desk whenever suits you.",
    "The quarterly figures are in the attached spreadsheet. Numbers are provisional until finance signs off.",
    "Good morning, the vendor confirmed the delivery window for Thursday afternoon.",
    "Following up on our conversation, here is the summary of the agreed next steps.",
    "Conference registration is confirmed. Joining details will be sent closer to the date.",
]
PHISH_CTA = [
    "Verify your account: http://{domain}/login/verify?email={email}",
    "Sign in here: http://{domain}/secure/account-update",
    "Confirm now: https://{domain}/auth/confirm?id={num}",
    "Unlock access: http://{ip}/webmail/login.php",
    "Review document: https://{domain}/docusign/review?token={num}",
    "Update billing: http://{domain}/billing/update-payment",
]
LEGIT_CTA = [
    "Details are on the intranet: https://{domain}/team/notes",
    "Document link: https://{domain}/docs/meeting-notes",
    "You can view the portal at https://{domain}/account",
    "",
    "",
]
PHISH_ATTACHMENTS = [
    ("invoice_{num}.pdf.exe", "application/octet-stream"),
    ("payment_advice.docm", "application/vnd.ms-word.document.macroenabled.12"),
    ("statement.zip", "application/zip"),
    ("receipt.html", "text/html"),
    ("purchase_order.js", "application/javascript"),
]
LEGIT_ATTACHMENTS = [
    ("meeting_notes.pdf", "application/pdf"),
    ("budget_q{num}.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
    ("agenda.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
]
FIRST_NAMES = ["sarah", "ahmed", "priya", "james", "lucia", "omar", "chen", "fatima", "daniel", "aisha"]


def _rand_ip(rng: random.Random) -> str:
    # RFC 5737 TEST-NET ranges only.
    net = rng.choice(["192.0.2", "198.51.100", "203.0.113"])
    return f"{net}.{rng.randint(1, 254)}"


def _build_message(subject: str, from_name: str, from_addr: str, to_addr: str, body: str,
                   html: str = "", attachments: List[Tuple[str, str]] | None = None,
                   reply_to: str = "", auth_results: str = "", rng: random.Random | None = None) -> bytes:
    rng = rng or random.Random()
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = f"{from_name} <{from_addr}>" if from_name else from_addr
    message["To"] = to_addr
    message["Date"] = format_datetime(utc_now())
    message["Message-ID"] = make_msgid(domain=from_addr.rsplit("@", 1)[1])
    message["MIME-Version"] = "1.0"
    message["Return-Path"] = f"<{from_addr}>"
    if reply_to:
        message["Reply-To"] = reply_to
    if auth_results:
        message["Authentication-Results"] = auth_results
    message["Received"] = (
        f"from mail.{from_addr.rsplit('@', 1)[1]} ([{_rand_ip(rng)}]) by mx.example.com "
        f"with ESMTP id {rng.randrange(10**8):08x}; {format_datetime(utc_now())}"
    )
    message.set_content(body)
    if html:
        message.add_alternative(html, subtype="html")
    for filename, mime in attachments or []:
        maintype, _, subtype = mime.partition("/")
        message.add_attachment(
            b"SYNTHETIC-SAMPLE-CONTENT-NOT-MALICIOUS",
            maintype=maintype or "application",
            subtype=subtype or "octet-stream",
            filename=filename,
        )
    return message.as_bytes()


# ---------------------------------------------------------------------------
# Hard cases
# ---------------------------------------------------------------------------
# Without these the two classes are separable on keywords alone and the model
# scores a meaningless 1.0. These templates deliberately overlap:
#   * "subtle phishing" - compromised-account / BEC style: passing
#     authentication, no attachment, little urgency, plausible domain.
#   * "noisy legitimate" - real transactional mail that genuinely contains
#     password-reset wording, invoices and login links.
SUBTLE_PHISH_SUBJECTS = [
    "Quick question",
    "Re: your earlier message",
    "Are you at your desk?",
    "Updated supplier bank details",
    "Can you action this today?",
    "Following up on the transfer",
]
SUBTLE_PHISH_BODIES = [
    "Hi, are you available? I need you to handle something for me before the end of the day. "
    "I am in a meeting so email only please.",
    "Please update the beneficiary account for our supplier to the details below before the next run. "
    "Let me know once it is done.",
    "Could you check whether the attached statement matches your records? I will call later to confirm.",
    "I need a favour. Can you arrange a payment to a new vendor today? Send me the confirmation when done.",
    "Short notice, but can you review the document I shared and reply with your approval?",
]
NOISY_LEGIT_SUBJECTS = [
    "Your password was changed successfully",
    "Action required: complete your account setup",
    "Invoice {num} from Office Supplies Ltd",
    "Security alert: new sign-in from a new device",
    "Your monthly invoice is ready to view",
    "Reminder: your subscription renews soon",
]
NOISY_LEGIT_BODIES = [
    "Your password was changed on 12 March. If this was not you, reset your password from the account "
    "settings page or contact the service desk.",
    "We noticed a sign-in from a new device. If this was you, no action is needed. Review recent activity "
    "in your account security settings.",
    "Your invoice is attached. Payment is due within 30 days under the agreed terms.",
    "To finish setting up your account, confirm your email address using the link in your account portal.",
    "Your subscription renews on the 1st. Update your billing details in the customer portal if anything "
    "has changed.",
]
# Bodies drawn by BOTH classes. Text alone cannot decide the label for these:
# only structural signals (authentication alignment, Reply-To, link host) differ,
# and those are deliberately made ambiguous too.
SHARED_AMBIGUOUS_BODIES = [
    "Please confirm the details below and reply when you have actioned it.",
    "Your account settings were updated. If this was not you, review your recent activity.",
    "The attached statement covers last month. Let me know if anything looks wrong.",
    "Can you confirm receipt of this and come back to me today?",
    "Access to the portal has been renewed for another 12 months. No action is needed.",
    "Following up on the item we discussed. Confirm the payment reference when you can.",
]

NOISY_LEGIT_CTA = [
    "Manage your account: https://{domain}/account/security",
    "View invoice: https://{domain}/billing/invoices/{num}",
    "Review activity: https://{domain}/account/activity",
]


def generate_corpus(n_phishing: int = 220, n_legitimate: int = 220, seed: int = 20260101) -> List[Dict[str, object]]:
    """Return a list of ``{"raw": bytes, "label": 0|1, "source": str}`` records."""
    rng = random.Random(seed)
    corpus: List[Dict[str, object]] = []

    # Roughly a quarter of each class is a hard case that overlaps the other.
    n_subtle = max(1, n_phishing // 4)
    n_noisy = max(1, n_legitimate // 4)

    for index in range(n_subtle):
        domain = rng.choice(LEGIT_DOMAINS)
        sender_name = rng.choice(FIRST_NAMES).capitalize()
        recipient = f"{rng.choice(FIRST_NAMES)}@example.com"
        subject = rng.choice(SUBTLE_PHISH_SUBJECTS)
        pool = SHARED_AMBIGUOUS_BODIES if rng.random() < 0.5 else SUBTLE_PHISH_BODIES
        body = "\n\n".join(
            [f"Hi {recipient.split('@')[0].capitalize()},", rng.choice(pool), f"Regards,\n{sender_name}"]
        )
        auth = "mx.example.com; spf=pass smtp.mailfrom=%s; dkim=pass header.d=%s; dmarc=pass header.from=%s" % (
            domain, domain, domain,
        )
        reply_to = f"{sender_name.lower()}.{rng.randrange(999)}@{rng.choice(PHISH_DOMAINS)}" if rng.random() < 0.5 else ""
        raw = _build_message(
            subject, sender_name, f"{sender_name.lower()}@{domain}", recipient, body, "", [], reply_to, auth, rng,
        )
        corpus.append({"raw": raw, "label": 1, "source": f"synthetic-phish-subtle-{index:04d}"})

    for index in range(n_noisy):
        domain = rng.choice(LEGIT_DOMAINS)
        recipient = f"{rng.choice(FIRST_NAMES)}@example.com"
        num = rng.randint(10000, 99999)
        subject = rng.choice(NOISY_LEGIT_SUBJECTS).format(num=num)
        cta = rng.choice(NOISY_LEGIT_CTA).format(domain=domain, num=num)
        pool = SHARED_AMBIGUOUS_BODIES if rng.random() < 0.5 else NOISY_LEGIT_BODIES
        body = "\n\n".join(
            [f"Hello {recipient.split('@')[0].capitalize()},", rng.choice(pool), cta,
             "This is an automated notification."]
        )
        html = (
            f"<html><body><p>{rng.choice(NOISY_LEGIT_BODIES)}</p>"
            f"<p><a href=\"{cta.split(' ')[-1]}\">{cta.split(' ')[-1]}</a></p></body></html>"
        ) if rng.random() < 0.6 else ""
        attachments = [("invoice_%d.pdf" % num, "application/pdf")] if rng.random() < 0.4 else []
        auth = "mx.example.com; spf=pass smtp.mailfrom=%s; dkim=pass header.d=%s; dmarc=pass header.from=%s" % (
            domain, domain, domain,
        )
        legit_reply_to = f"support@{rng.choice(LEGIT_DOMAINS)}" if rng.random() < 0.5 else ""
        raw = _build_message(
            subject, rng.choice(["Account Services", "Billing", "Security Notifications"]),
            f"no-reply@{domain}", recipient, body, html, attachments, legit_reply_to, auth, rng,
        )
        corpus.append({"raw": raw, "label": 0, "source": f"synthetic-legit-noisy-{index:04d}"})

    for index in range(n_phishing - n_subtle):
        domain = rng.choice(PHISH_DOMAINS)
        recipient = f"{rng.choice(FIRST_NAMES)}@example.com"
        num = rng.randint(1000, 99999)
        subject = rng.choice(PHISH_SUBJECTS).format(num=num)
        blocks = rng.sample(PHISH_BODY_BLOCKS, k=rng.randint(1, 3))
        cta = rng.choice(PHISH_CTA).format(domain=domain, email=recipient, num=num, ip=_rand_ip(rng))
        body = "\n\n".join(["Dear Customer," if rng.random() < 0.7 else f"Hello {recipient.split('@')[0]},",
                            *blocks, cta, "Regards,", rng.choice(["IT Support", "Security Team", "Billing Department"])])
        html = ""
        if rng.random() < 0.55:
            label_domain = rng.choice(LEGIT_DOMAINS)
            html = (
                f"<html><body><p>{blocks[0]}</p>"
                f"<p><a href=\"{cta.split(' ')[-1]}\">https://{label_domain}/secure-login</a></p>"
                + ("<form action=\"http://%s/collect\"><input type=\"password\" name=\"pw\"></form>" % domain
                   if rng.random() < 0.3 else "")
                + "</body></html>"
            )
        attachments = [(a[0].format(num=num), a[1])] if (a := rng.choice(PHISH_ATTACHMENTS)) and rng.random() < 0.45 else []
        reply_to = f"reply@{rng.choice(PHISH_DOMAINS)}" if rng.random() < 0.6 else ""
        auth = rng.choice(
            [
                "mx.example.com; spf=fail smtp.mailfrom=%s; dkim=none; dmarc=fail header.from=%s" % (domain, domain),
                "mx.example.com; spf=softfail smtp.mailfrom=%s; dkim=fail; dmarc=fail header.from=%s" % (domain, domain),
                "",
            ]
        )
        raw = _build_message(
            subject,
            rng.choice(["Microsoft Account Team", "IT Helpdesk", "Payroll", "PayPal Service", "HR Department", ""]),
            f"{rng.choice(['support', 'security', 'no-reply', 'billing', 'admin'])}@{domain}",
            recipient, body, html, attachments, reply_to, auth, rng,
        )
        corpus.append({"raw": raw, "label": 1, "source": f"synthetic-phish-{index:04d}"})

    for index in range(n_legitimate - n_noisy):
        domain = rng.choice(LEGIT_DOMAINS)
        sender_name = rng.choice(FIRST_NAMES).capitalize()
        sender = f"{sender_name.lower()}@{domain}"
        recipient = f"{rng.choice(FIRST_NAMES)}@example.com"
        num = rng.randint(1, 4)
        subject = rng.choice(LEGIT_SUBJECTS).format(num=num)
        blocks = rng.sample(LEGIT_BODY_BLOCKS, k=rng.randint(1, 2))
        cta = rng.choice(LEGIT_CTA).format(domain=domain)
        body = "\n\n".join([f"Hi {recipient.split('@')[0].capitalize()},", *blocks, cta, f"Thanks,\n{sender_name}"])
        html = f"<html><body><p>{blocks[0]}</p></body></html>" if rng.random() < 0.4 else ""
        attachments = [(a[0].format(num=num), a[1])] if (a := rng.choice(LEGIT_ATTACHMENTS)) and rng.random() < 0.35 else []
        auth = "mx.example.com; spf=pass smtp.mailfrom=%s; dkim=pass header.d=%s; dmarc=pass header.from=%s" % (
            domain, domain, domain,
        )
        raw = _build_message(subject, sender_name, sender, recipient, body, html, attachments, "", auth, rng)
        corpus.append({"raw": raw, "label": 0, "source": f"synthetic-legit-{index:04d}"})

    rng.shuffle(corpus)
    return corpus


DATASET_METADATA = {
    "name": "phishguard-synthetic-demo-v1",
    "nature": "synthetic",
    "generator": "app.detection.training_data.generate_corpus",
    "label_definition": {"1": "phishing", "0": "legitimate"},
    "infrastructure_values": "RFC 2606 reserved domains and RFC 5737 documentation IP ranges only",
    "limitations": [
        "Emails are template-generated, so vocabulary and structure are far less varied than real mail.",
        "Metrics measured on this corpus describe separability of the synthetic templates, NOT real-world accuracy.",
        "The model must be retrained on a vetted, organisation-specific corpus before operational use.",
        "No real malicious samples are included; obfuscation techniques seen in the wild are under-represented.",
        "About a quarter of each class is a deliberately overlapping hard case (subtle BEC-style phishing with "
        "passing authentication, and genuine transactional mail containing password-reset or invoice wording), "
        "so the measured scores are not a trivially separable keyword split.",
    ],
}
