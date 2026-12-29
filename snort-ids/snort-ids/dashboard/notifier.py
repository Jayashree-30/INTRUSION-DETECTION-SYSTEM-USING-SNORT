"""Push notifications for serious alerts: Telegram, Slack/Discord/any webhook, e-mail (SMTP).
Configured only through environment variables; with none set it does nothing."""
import json
import os
import smtplib
import time
import urllib.parse
import urllib.request
from email.message import EmailMessage


class Notifier:
    def __init__(self, env=None):
        e = os.environ if env is None else env
        self.tg_token, self.tg_chat = e.get("TELEGRAM_BOT_TOKEN"), e.get("TELEGRAM_CHAT_ID")
        self.tg_api = e.get("TELEGRAM_API", "https://api.telegram.org")
        self.webhook = e.get("WEBHOOK_URL")
        self.smtp_host, self.smtp_port = e.get("SMTP_HOST"), int(e.get("SMTP_PORT", "587"))
        self.smtp_user, self.smtp_pass = e.get("SMTP_USER"), e.get("SMTP_PASS")
        self.mail_to = e.get("MAIL_TO")
        self.max_priority = int(e.get("NOTIFY_MAX_PRIORITY", "1"))   # 1 = high only, 2 = high+medium
        self.cooldown = int(e.get("NOTIFY_COOLDOWN", "60"))          # seconds per (signature, source)
        self._last, self.sent, self.errors = {}, 0, []

    def channels(self):
        c = []
        if self.tg_token and self.tg_chat: c.append("telegram")
        if self.webhook: c.append("webhook")
        if self.smtp_host and self.mail_to: c.append("email")
        return c

    @staticmethod
    def format(a):
        return (f"\U0001F6A8 Snort alert [{a['severity'].upper()}]\n{a['msg']}\n"
                f"{a['src']}{':%s' % a['sport'] if a.get('sport') else ''} -> "
                f"{a['dst']}{':%s' % a['dport'] if a.get('dport') else ''}  ({a['proto']})\n"
                f"SID {a['sid']} at {a['time']}")

    def notify(self, a, now=None, force=False):
        chans = self.channels()
        if not chans:
            return []
        if not force:
            if a["priority"] > self.max_priority:
                return []
            now = time.time() if now is None else now
            key = (a["sid"], a["src"])
            if now - self._last.get(key, 0) < self.cooldown:
                return []
            self._last[key] = now
        text, done = self.format(a), []
        for ch in chans:
            try:
                getattr(self, "_" + ch)(a, text)
                done.append(ch)
                self.sent += 1
            except Exception as ex:                       # never let a channel crash the worker
                self.errors = (self.errors + [f"{ch}: {ex}"])[-5:]
        return done

    def _post(self, url, data, headers):
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        urllib.request.urlopen(req, timeout=5).read()

    def _telegram(self, a, text):
        url = f"{self.tg_api}/bot{self.tg_token}/sendMessage"
        body = urllib.parse.urlencode({"chat_id": self.tg_chat, "text": text}).encode()
        self._post(url, body, {"Content-Type": "application/x-www-form-urlencoded"})

    def _webhook(self, a, text):   # "text" = Slack, "content" = Discord
        body = json.dumps({"text": text, "content": text, "alert": a}).encode()
        self._post(self.webhook, body, {"Content-Type": "application/json"})

    def _email(self, a, text):
        m = EmailMessage()
        m["Subject"], m["From"], m["To"] = f"[Snort {a['severity'].upper()}] {a['msg']}", self.smtp_user or "snort@localhost", self.mail_to
        m.set_content(text)
        with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=10) as s:
            s.starttls()
            if self.smtp_user:
                s.login(self.smtp_user, self.smtp_pass or "")
            s.send_message(m)
