"""DocFortress Offline — Simplified PySide6 Desktop GUI.

Tabs:
  1. 📱 My Device  — view/export your public key; import recipient keys
  2. 🔒 Encrypt    — pick any file, choose who can open it, save .secure package
  3. 🔓 Decrypt    — open a .secure package using this device's private key
  4. 📋 Activity   — tamper-evident audit log with chain verify & cleanup
"""

import json
from pathlib import Path

from PySide6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QTabWidget,
    QLabel, QPushButton, QTableWidget, QTableWidgetItem, QHeaderView,
    QFileDialog, QMessageBox, QTextEdit, QLineEdit, QCheckBox,
    QGroupBox, QFrame, QApplication,
)
from PySide6.QtCore import Qt
from PySide6.QtGui import QFont, QColor

from offline.app.database.connection import init_offline_db, get_offline_db
from offline.app.database.models import OfflineDevice, OfflineAuditLog, OfflineDocument
from offline.app.security.device_keys import DeviceKeyManager
from offline.app.services.offline_packager import OfflinePackagingService
from offline.app.services.audit_service import HashLinkedAuditService
from shared.crypto.signatures import (
    generate_ed25519_keypair,
    ed25519_public_to_bytes,
    ed25519_private_to_bytes,
    ed25519_private_from_bytes,
)
from shared.crypto.key_exchange import (
    generate_x25519_keypair,
    x25519_public_to_bytes,
    x25519_private_to_bytes,
    x25519_private_from_bytes,
)
from shared.utils.serialization import b64encode_str, b64decode_str

# ── Persistent key file paths ───────────────────────────────────────────────
_KEYS_DIR      = Path(__file__).resolve().parent.parent.parent.parent / "data" / "offline"
_OWNER_KEY_FILE  = _KEYS_DIR / "owner_signing_key.json"
_DEVICE_KEY_FILE = _KEYS_DIR / "primary_device_key.json"


def _load_or_create_owner_keys():
    """Return (priv, pub, owner_id) — load from disk or generate once."""
    _KEYS_DIR.mkdir(parents=True, exist_ok=True)
    if _OWNER_KEY_FILE.exists():
        with open(_OWNER_KEY_FILE, "r", encoding="utf-8") as f:
            d = json.load(f)
        priv = ed25519_private_from_bytes(b64decode_str(d["private_key"]))
        return priv, priv.public_key(), d.get("owner_id", "OWNER-ADMIN-01")
    priv, pub = generate_ed25519_keypair()
    with open(_OWNER_KEY_FILE, "w", encoding="utf-8") as f:
        json.dump({
            "owner_id": "OWNER-ADMIN-01",
            "private_key": b64encode_str(ed25519_private_to_bytes(priv)),
            "public_key":  b64encode_str(ed25519_public_to_bytes(pub)),
        }, f, indent=2)
    return priv, pub, "OWNER-ADMIN-01"


def _load_or_create_device_keys():
    """Return (dev_id, dev_name, sign_priv, enc_priv) — load from disk or generate once."""
    _KEYS_DIR.mkdir(parents=True, exist_ok=True)
    if _DEVICE_KEY_FILE.exists():
        with open(_DEVICE_KEY_FILE, "r", encoding="utf-8") as f:
            d = json.load(f)
        sign_priv = ed25519_private_from_bytes(b64decode_str(d["sign_private_key"]))
        enc_priv  = x25519_private_from_bytes(b64decode_str(d["enc_private_key"]))
        return d["device_id"], d.get("device_name", "Local-Field-Laptop"), sign_priv, enc_priv
    # First run — generate & persist
    from shared.utils.identifiers import generate_device_id
    dev_id    = generate_device_id()
    sign_priv, _ = generate_ed25519_keypair()
    enc_priv,  _ = generate_x25519_keypair()
    with open(_DEVICE_KEY_FILE, "w", encoding="utf-8") as f:
        json.dump({
            "device_id":       dev_id,
            "device_name":     "My-Device",
            "sign_private_key": b64encode_str(ed25519_private_to_bytes(sign_priv)),
            "enc_private_key":  b64encode_str(x25519_private_to_bytes(enc_priv)),
        }, f, indent=2)
    return dev_id, "My-Device", sign_priv, enc_priv


# ── Stylesheet ───────────────────────────────────────────────────────────────
_QSS = """
QMainWindow, QWidget {
    background: #f1f5f9;
    font-family: 'Segoe UI';
    font-size: 12px;
    color: #1e293b;
}
QLabel        { color: #1e293b; }
QCheckBox     { color: #1e293b; }
QRadioButton  { color: #1e293b; }

QTabWidget::pane  { border: 1px solid #cbd5e1; border-radius: 6px; background: white; }
QTabBar::tab      { padding: 9px 20px; border-radius: 4px 4px 0 0;
                    background: #e2e8f0; color: #475569; }
QTabBar::tab:selected { background: #2563eb; color: white; font-weight: bold; }

QGroupBox {
    border: 1px solid #e2e8f0;
    border-radius: 8px;
    margin-top: 10px;
    padding: 14px 10px 10px 10px;
    background: white;
    color: #1e293b;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 12px;
    padding: 0 6px;
    color: #334155;
    font-weight: bold;
}

QPushButton {
    border-radius: 5px;
    padding: 7px 16px;
    border: none;
    background: #e2e8f0;
    color: #1e293b;
}
QPushButton:hover    { background: #cbd5e1; }
QPushButton:disabled { background: #e2e8f0; color: #94a3b8; }

QLineEdit {
    border: 1px solid #cbd5e1;
    border-radius: 5px;
    padding: 5px 8px;
    background: white;
    color: #1e293b;
}
QLineEdit::placeholder { color: #94a3b8; }

QTextEdit {
    border: 1px solid #e2e8f0;
    border-radius: 5px;
    background: #f8fafc;
    color: #1e293b;
}

QTableWidget {
    border: 1px solid #e2e8f0;
    gridline-color: #f1f5f9;
    background: white;
    alternate-background-color: #f8fafc;
    color: #1e293b;
}
QTableWidget QTableCornerButton::section { background: #f1f5f9; }
QHeaderView::section {
    background: #f1f5f9;
    color: #475569;
    font-weight: bold;
    border: none;
    padding: 6px;
}

QScrollBar:vertical   { background: #f1f5f9; width: 8px; border-radius: 4px; }
QScrollBar::handle:vertical { background: #cbd5e1; border-radius: 4px; }
"""


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("DocFortress — Secure File Transfer")
        self.resize(960, 700)
        self.setStyleSheet(_QSS)

        # State
        self.last_decrypted_bytes    = None
        self.last_decrypted_filename = "decrypted_file"
        self.recip_checkboxes: dict  = {}

        # Init DB
        init_offline_db()
        self.db = get_offline_db()

        # Load persistent keys
        self.owner_sign_priv, self.owner_sign_pub, self.owner_id = _load_or_create_owner_keys()
        self.active_dev_id, self._dev_name, self.active_dev_sign_priv, self.active_dev_enc_priv = (
            _load_or_create_device_keys()
        )

        # Ensure this device is enrolled in DB
        self._ensure_self_enrolled()

        # Build UI
        self._setup_ui()
        self._refresh_all()

    # ── Bootstrap ────────────────────────────────────────────────────────────

    def _ensure_self_enrolled(self):
        existing = self.db.query(OfflineDevice).filter(
            OfflineDevice.device_id == self.active_dev_id
        ).first()
        if existing:
            return
        req  = DeviceKeyManager.export_registration_request(
            self.active_dev_id, self._dev_name,
            self.active_dev_sign_priv, self.active_dev_enc_priv.public_key()
        )
        cert = DeviceKeyManager.approve_device_registration(req, self.owner_id, self.owner_sign_priv)
        self.db.add(OfflineDevice(
            device_id=self.active_dev_id,
            device_name=self._dev_name,
            public_sign_key=req.public_sign_key,
            public_enc_key=req.public_enc_key,
            registration_status="APPROVED",
            owner_certificate_signature=cert.owner_signature,
        ))
        self.db.commit()

    # ── UI setup ─────────────────────────────────────────────────────────────

    def _setup_ui(self):
        root = QWidget()
        self.setCentralWidget(root)
        main = QVBoxLayout(root)
        main.setContentsMargins(0, 0, 0, 0)
        main.setSpacing(0)

        # ── Top header bar ──
        hbar = QWidget()
        hbar.setStyleSheet("background: #1e3a5f;")
        hbar.setFixedHeight(56)
        h_row = QHBoxLayout(hbar)
        h_row.setContentsMargins(18, 0, 18, 0)

        logo = QLabel("🛡️  DocFortress")
        logo.setStyleSheet("color: white; font-size: 15px; font-weight: bold;")
        h_row.addWidget(logo)

        h_row.addStretch()

        self._hdr_device = QLabel(f"🖥  {self._dev_name}  ·  {self.active_dev_id}")
        self._hdr_device.setStyleSheet("color: #93c5fd; font-size: 11px;")
        h_row.addWidget(self._hdr_device)
        main.addWidget(hbar)

        # ── Tab widget ──
        inner = QWidget()
        inner_layout = QVBoxLayout(inner)
        inner_layout.setContentsMargins(14, 10, 14, 14)

        self.tabs = QTabWidget()
        self.tabs.setFont(QFont("Segoe UI", 10))
        inner_layout.addWidget(self.tabs)
        main.addWidget(inner)

        self._build_tab_mydevice()
        self._build_tab_encrypt()
        self._build_tab_decrypt()
        self._build_tab_activity()

    # ── Tab 1 — My Device ────────────────────────────────────────────────────

    def _build_tab_mydevice(self):
        tab = QWidget()
        self.tabs.addTab(tab, "📱  My Device")
        layout = QVBoxLayout(tab)
        layout.setSpacing(10)

        # How-it-works banner
        banner = QLabel(
            "   How to send an encrypted file to another device:\n"
            "   ① The recipient runs DocFortress → 'Export My Key File' → saves a .json file\n"
            "   ② You import that .json here (Import Recipient Key)\n"
            "   ③ Go to Encrypt tab → choose file → their name appears → Encrypt → share .secure file\n"
            "   ④ Recipient opens DocFortress → Decrypt tab → opens .secure → saves the file"
        )
        banner.setWordWrap(True)
        banner.setStyleSheet(
            "background:#eff6ff; border:1px solid #bfdbfe; border-radius:8px;"
            "padding:12px; color:#1e40af; line-height:160%;"
        )
        layout.addWidget(banner)

        # ── Identity card ──
        id_box = QGroupBox("This Device")
        id_layout = QVBoxLayout(id_box)

        row1 = QHBoxLayout()
        row1.addWidget(QLabel("Device ID:"))
        lbl_id = QLabel(self.active_dev_id)
        lbl_id.setStyleSheet("font-weight:bold; font-family:Consolas; color:#2563eb; font-size:13px;")
        row1.addWidget(lbl_id)
        row1.addStretch()
        btn_copy = QPushButton("📋  Copy ID")
        btn_copy.setFixedWidth(100)
        btn_copy.clicked.connect(lambda: self._copy_to_clipboard(self.active_dev_id, "Device ID"))
        row1.addWidget(btn_copy)
        id_layout.addLayout(row1)

        row2 = QHBoxLayout()
        row2.addWidget(QLabel("Device Name:"))
        lbl_name = QLabel(self._dev_name)
        lbl_name.setStyleSheet("font-weight:bold;")
        row2.addWidget(lbl_name)
        row2.addStretch()
        id_layout.addLayout(row2)

        sep = QFrame()
        sep.setFrameShape(QFrame.HLine)
        sep.setStyleSheet("border-top:1px solid #e2e8f0; margin:6px 0;")
        id_layout.addWidget(sep)

        btn_export = QPushButton("📤  Export My Key File   (share with the person who will encrypt for you)")
        btn_export.setStyleSheet("background:#2563eb; color:white; font-weight:bold; padding:10px; font-size:12px;")
        btn_export.clicked.connect(self._export_my_key)
        id_layout.addWidget(btn_export)
        layout.addWidget(id_box)

        # ── Recipients list ──
        recip_box = QGroupBox("People I Can Encrypt Files For")
        recip_layout = QVBoxLayout(recip_box)

        btn_row = QHBoxLayout()
        btn_import = QPushButton("📥  Import Recipient Key File...")
        btn_import.setStyleSheet("background:#059669; color:white; font-weight:bold; padding:8px 14px;")
        btn_import.clicked.connect(self._import_recipient_key)
        btn_row.addWidget(btn_import)

        btn_remove = QPushButton("❌  Remove Selected")
        btn_remove.setStyleSheet("background:#dc2626; color:white; padding:8px 14px;")
        btn_remove.clicked.connect(self._remove_recipient)
        btn_row.addWidget(btn_remove)
        btn_row.addStretch()
        recip_layout.addLayout(btn_row)

        self.recip_table = QTableWidget()
        self.recip_table.setColumnCount(3)
        self.recip_table.setHorizontalHeaderLabels(["Device ID", "Device Name", "Status"])
        self.recip_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.recip_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.recip_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.recip_table.setAlternatingRowColors(True)
        self.recip_table.setMinimumHeight(140)
        recip_layout.addWidget(self.recip_table)
        layout.addWidget(recip_box)

    # ── Tab 2 — Encrypt ──────────────────────────────────────────────────────

    def _build_tab_encrypt(self):
        tab = QWidget()
        self.tabs.addTab(tab, "🔒  Encrypt File")
        layout = QVBoxLayout(tab)
        layout.setSpacing(10)

        # Step 1
        g1 = QGroupBox("① Select the file you want to protect")
        r1 = QHBoxLayout(g1)
        self.txt_enc_file = QLineEdit()
        self.txt_enc_file.setPlaceholderText("Any file type — PDF, Word, image, zip...")
        btn_br = QPushButton("Browse…")
        btn_br.clicked.connect(self._browse_encrypt_file)
        r1.addWidget(self.txt_enc_file)
        r1.addWidget(btn_br)
        layout.addWidget(g1)

        # Step 2
        g2 = QGroupBox("② Who can open this file?")
        self.recip_check_layout = QVBoxLayout(g2)
        layout.addWidget(g2)

        # Step 3
        g3 = QGroupBox("③ Encrypt & save .secure package")
        g3_layout = QVBoxLayout(g3)

        btn_enc = QPushButton("🔒   Encrypt Now")
        btn_enc.setStyleSheet(
            "background:#059669; color:white; font-weight:bold;"
            "font-size:14px; padding:12px; border-radius:6px;"
        )
        btn_enc.clicked.connect(self._do_encrypt)
        g3_layout.addWidget(btn_enc)

        self.txt_enc_log = QTextEdit()
        self.txt_enc_log.setReadOnly(True)
        self.txt_enc_log.setMaximumHeight(120)
        self.txt_enc_log.setPlaceholderText("Result will appear here…")
        g3_layout.addWidget(self.txt_enc_log)
        layout.addWidget(g3)
        layout.addStretch()

    # ── Tab 3 — Decrypt ──────────────────────────────────────────────────────

    def _build_tab_decrypt(self):
        tab = QWidget()
        self.tabs.addTab(tab, "🔓  Decrypt File")
        layout = QVBoxLayout(tab)
        layout.setSpacing(10)

        note = QLabel(
            "   Open a .secure file sent to you. "
            "DocFortress automatically uses this device's private key — no password needed."
        )
        note.setWordWrap(True)
        note.setStyleSheet(
            "background:#f0fdf4; border:1px solid #bbf7d0; border-radius:8px;"
            "padding:12px; color:#15803d;"
        )
        layout.addWidget(note)

        # File picker
        fg = QGroupBox("① Select the .secure package file")
        fr = QHBoxLayout(fg)
        self.txt_dec_file = QLineEdit()
        self.txt_dec_file.setPlaceholderText("*.secure file received from another device…")
        btn_br = QPushButton("Browse…")
        btn_br.clicked.connect(self._browse_decrypt_file)
        fr.addWidget(self.txt_dec_file)
        fr.addWidget(btn_br)
        layout.addWidget(fg)

        # Decrypt button
        btn_dec = QPushButton("🔓   Decrypt & Verify")
        btn_dec.setStyleSheet(
            "background:#2563eb; color:white; font-weight:bold;"
            "font-size:14px; padding:12px; border-radius:6px;"
        )
        btn_dec.clicked.connect(self._do_decrypt)
        layout.addWidget(btn_dec)

        # Result
        rg = QGroupBox("② Decrypted content")
        r_layout = QVBoxLayout(rg)
        self.txt_dec_view = QTextEdit()
        self.txt_dec_view.setReadOnly(True)
        self.txt_dec_view.setFont(QFont("Consolas", 9))
        self.txt_dec_view.setPlaceholderText("Preview appears here after decryption…")
        r_layout.addWidget(self.txt_dec_view)

        self.btn_save_dec = QPushButton("💾   Save Decrypted File to Disk…")
        self.btn_save_dec.setStyleSheet(
            "background:#059669; color:white; font-weight:bold; padding:10px; border-radius:6px;"
        )
        self.btn_save_dec.setEnabled(False)
        self.btn_save_dec.clicked.connect(self._save_decrypted)
        r_layout.addWidget(self.btn_save_dec)
        layout.addWidget(rg)

    # ── Tab 4 — Activity ─────────────────────────────────────────────────────

    def _build_tab_activity(self):
        tab = QWidget()
        self.tabs.addTab(tab, "📋  Activity Log")
        layout = QVBoxLayout(tab)

        tb = QHBoxLayout()
        btn_v = QPushButton("🔍  Verify Chain Integrity")
        btn_v.setStyleSheet("background:#4f46e5; color:white; font-weight:bold; padding:8px 16px;")
        btn_v.clicked.connect(self._verify_audit)
        tb.addWidget(btn_v)

        self.lbl_chain = QLabel("Not verified yet")
        self.lbl_chain.setStyleSheet("padding-left:12px; font-weight:bold; color:#64748b;")
        tb.addWidget(self.lbl_chain)
        tb.addStretch()

        btn_rf = QPushButton("🔄  Refresh")
        btn_rf.clicked.connect(self._refresh_audit_table)
        tb.addWidget(btn_rf)

        btn_cl = QPushButton("🧹  Clean Up Old Records")
        btn_cl.setStyleSheet("background:#b91c1c; color:white; font-weight:bold; padding:8px 14px;")
        btn_cl.clicked.connect(self._cleanup_old_records)
        tb.addWidget(btn_cl)
        layout.addLayout(tb)

        self.audit_table = QTableWidget()
        self.audit_table.setColumnCount(5)
        self.audit_table.setHorizontalHeaderLabels(["#", "Event", "Device", "Result", "Timestamp"])
        self.audit_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.audit_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.audit_table.setAlternatingRowColors(True)
        layout.addWidget(self.audit_table)

    # ── Action handlers ──────────────────────────────────────────────────────

    def _copy_to_clipboard(self, text, label="Text"):
        QApplication.clipboard().setText(text)
        QMessageBox.information(self, "Copied", f"{label} copied to clipboard.")

    def _export_my_key(self):
        """Save a shareable public-key JSON for this device."""
        default_name = f"{self._dev_name.replace(' ', '_')}_key.json"
        path, _ = QFileDialog.getSaveFileName(
            self, "Export My Key File", default_name, "Key Files (*.json)"
        )
        if not path:
            return

        enc_pub_b64  = b64encode_str(x25519_public_to_bytes(self.active_dev_enc_priv.public_key()))
        sign_pub_b64 = b64encode_str(ed25519_public_to_bytes(self.active_dev_sign_priv.public_key()))

        payload = {
            "docfortress_key": "v1",
            "device_id":       self.active_dev_id,
            "device_name":     self._dev_name,
            "public_enc_key":  enc_pub_b64,
            "public_sign_key": sign_pub_b64,
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)

        QMessageBox.information(self, "Key Exported ✅",
            f"Key file saved:\n{path}\n\n"
            "Share this file with whoever will encrypt files for you.\n"
            "It contains only PUBLIC keys — completely safe to share."
        )

    def _import_recipient_key(self):
        """Import another device's public key so we can encrypt files for them."""
        path, _ = QFileDialog.getOpenFileName(
            self, "Import Recipient Key File", "", "Key Files (*.json);;All Files (*)"
        )
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)

            if data.get("docfortress_key") != "v1":
                QMessageBox.warning(self, "Wrong File",
                    "This file doesn't look like a DocFortress key export.\n"
                    "Ask the recipient to use 'Export My Key File' in their DocFortress app."
                )
                return

            dev_id       = data["device_id"]
            dev_name     = data.get("device_name", "Unknown Device")
            pub_enc_key  = data["public_enc_key"]
            pub_sign_key = data.get("public_sign_key", pub_enc_key)

            if dev_id == self.active_dev_id:
                QMessageBox.information(self, "That's You!", "This key file is from this device — it's already included.")
                return

            existing = self.db.query(OfflineDevice).filter(OfflineDevice.device_id == dev_id).first()
            if existing:
                existing.device_name  = dev_name
                existing.public_enc_key  = pub_enc_key
                existing.public_sign_key = pub_sign_key
                existing.registration_status = "APPROVED"
                self.db.commit()
                msg = f"Recipient '{dev_name}' updated."
            else:
                self.db.add(OfflineDevice(
                    device_id=dev_id,
                    device_name=dev_name,
                    public_sign_key=pub_sign_key,
                    public_enc_key=pub_enc_key,
                    registration_status="APPROVED",
                    owner_certificate_signature="IMPORTED",
                ))
                self.db.commit()
                msg = f"Recipient '{dev_name}' ({dev_id}) added.\nThey will appear in the Encrypt tab."

            self._refresh_all()
            QMessageBox.information(self, "Recipient Added ✅", msg)

        except KeyError as e:
            QMessageBox.critical(self, "Invalid Key File", f"Missing field in key file: {e}")
        except Exception as e:
            QMessageBox.critical(self, "Import Failed", str(e))

    def _remove_recipient(self):
        row = self.recip_table.currentRow()
        if row < 0:
            QMessageBox.warning(self, "Nothing Selected", "Click a row in the table first.")
            return
        dev_id = self.recip_table.item(row, 0).text()
        if dev_id == self.active_dev_id:
            QMessageBox.warning(self, "Cannot Remove", "You cannot remove your own device.")
            return
        if QMessageBox.question(self, "Confirm", f"Remove recipient {dev_id}?",
                                QMessageBox.Yes | QMessageBox.No) == QMessageBox.Yes:
            self.db.query(OfflineDevice).filter(OfflineDevice.device_id == dev_id).delete()
            self.db.commit()
            self._refresh_all()

    def _browse_encrypt_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select File to Encrypt", "", "All Files (*.*)")
        if path:
            self.txt_enc_file.setText(path)

    def _browse_decrypt_file(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Select Encrypted Package", "",
            "DocFortress Packages (*.secure);;All Files (*)"
        )
        if path:
            self.txt_dec_file.setText(path)

    def _do_encrypt(self):
        doc_path = self.txt_enc_file.text().strip()
        if not doc_path or not Path(doc_path).is_file():
            QMessageBox.warning(self, "No File Selected", "Please browse and select a file to encrypt.")
            return

        # Always include self; add any ticked recipients
        selected = {self.active_dev_id}
        for dev_id, cb in self.recip_checkboxes.items():
            if cb.isChecked():
                selected.add(dev_id)
        selected = list(selected)

        save_dir = QFileDialog.getExistingDirectory(self, "Choose Where to Save the .secure Package")
        if not save_dir:
            return

        try:
            with open(doc_path, "rb") as f:
                doc_bytes = f.read()

            pkg, out_path = OfflinePackagingService.create_package(
                db=self.db,
                document_bytes=doc_bytes,
                filename=Path(doc_path).name,
                owner_id=self.owner_id,
                owner_sign_priv=self.owner_sign_priv,
                authorized_device_ids=selected,
                output_dir=save_dir,
            )

            self.txt_enc_log.setStyleSheet("color: #15803d;")
            self.txt_enc_log.setText(
                f"✅  Encryption successful!\n\n"
                f"  Original file : {Path(doc_path).name}  ({len(doc_bytes):,} bytes)\n"
                f"  Package ID    : {pkg.package_id}\n"
                f"  Authorized    : {', '.join(selected)}\n"
                f"  Saved to      : {out_path}\n\n"
                f"→  Transfer the .secure file to the recipient via USB or secure channel."
            )
            QMessageBox.information(self, "Encrypted ✅", f"Package saved to:\n{out_path}")
            self._refresh_audit_table()

        except Exception as e:
            self.txt_enc_log.setStyleSheet("color: #dc2626;")
            self.txt_enc_log.setText(f"❌  Encryption failed:\n{e}")
            QMessageBox.critical(self, "Encryption Failed", str(e))

    def _do_decrypt(self):
        pkg_path = self.txt_dec_file.text().strip()
        if not pkg_path or not Path(pkg_path).is_file():
            QMessageBox.warning(self, "No File Selected", "Please browse and select a .secure package.")
            return

        try:
            with open(pkg_path, "rb") as f:
                pkg_bytes = f.read()

            plaintext = OfflinePackagingService.decrypt_package_on_device(
                db=self.db,
                package_bytes=pkg_bytes,
                device_id=self.active_dev_id,
                device_enc_priv=self.active_dev_enc_priv,
                device_sign_priv=self.active_dev_sign_priv,
            )

            # Recover original filename
            orig_name = Path(pkg_path).stem
            try:
                pd = json.loads(pkg_bytes.decode("utf-8"))
                orig_name = pd.get("original_filename", orig_name)
            except Exception:
                pass

            self.last_decrypted_bytes    = plaintext
            self.last_decrypted_filename = f"decrypted_{orig_name}"

            # Preview
            try:
                preview = plaintext.decode("utf-8")
                if len(preview) > 2500:
                    preview = preview[:2500] + "\n\n… [truncated — save to view full file] …"
            except Exception:
                preview = (
                    f"[Binary file — cannot display as text]\n"
                    f"Size   : {len(plaintext):,} bytes\n"
                    f"Header : {plaintext[:16].hex().upper()}\n\n"
                    f"Click 'Save Decrypted File' below to save it to disk."
                )

            self.txt_dec_view.setStyleSheet("color: #15803d;")
            self.txt_dec_view.setText(
                f"✅  Decrypted successfully!\n"
                f"File: {orig_name}   ({len(plaintext):,} bytes)\n"
                f"{'─' * 55}\n\n{preview}"
            )
            self.btn_save_dec.setText(f"💾   Save  '{orig_name}'  to Disk…")
            self.btn_save_dec.setEnabled(True)
            self._refresh_audit_table()

        except Exception as e:
            self.txt_dec_view.setStyleSheet("color: #dc2626;")
            self.txt_dec_view.setText(
                f"❌  Decryption failed.\n\n"
                f"Reason: {e}\n\n"
                f"Make sure:\n"
                f"  • This device ({self.active_dev_id}) was authorized when the package was created.\n"
                f"  • You are using the correct device key files in data/offline/."
            )
            self.btn_save_dec.setEnabled(False)
            self._refresh_audit_table()

    def _save_decrypted(self):
        if not self.last_decrypted_bytes:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Save Decrypted File", self.last_decrypted_filename, "All Files (*.*)"
        )
        if path:
            with open(path, "wb") as f:
                f.write(self.last_decrypted_bytes)
            QMessageBox.information(self, "Saved ✅", f"File saved to:\n{path}")

    def _verify_audit(self):
        is_valid, msg, _ = HashLinkedAuditService.verify_audit_chain(self.db)
        if is_valid:
            self.lbl_chain.setText(f"✅  {msg}")
            self.lbl_chain.setStyleSheet("color:#16a34a; font-weight:bold; padding-left:12px;")
            QMessageBox.information(self, "Chain Verified ✅", f"Audit chain is intact.\n{msg}")
        else:
            self.lbl_chain.setText(f"❌  {msg}")
            self.lbl_chain.setStyleSheet("color:#dc2626; font-weight:bold; padding-left:12px;")
            QMessageBox.critical(self, "Tampering Detected!", f"Chain integrity failed:\n{msg}")

    def _cleanup_old_records(self):
        reply = QMessageBox.question(
            self, "Confirm Cleanup",
            "This will delete:\n"
            "  • All activity logs\n"
            "  • All document records\n"
            "  • All imported recipient keys\n\n"
            "Your own device key is preserved.\n\nProceed?",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
        )
        if reply != QMessageBox.Yes:
            return
        try:
            self.db.query(OfflineAuditLog).delete()
            self.db.query(OfflineDocument).delete()
            self.db.query(OfflineDevice).filter(
                OfflineDevice.device_id != self.active_dev_id
            ).delete()
            self.db.commit()
            HashLinkedAuditService.record_event(
                self.db, device_id=self.owner_id,
                event_type="GENESIS", result="INITIALIZED", document_id="GENESIS_BLOCK",
            )
            self._refresh_all()
            QMessageBox.information(self, "Done ✅", "Records cleaned. Fresh log started.")
        except Exception as e:
            QMessageBox.critical(self, "Error", str(e))

    # ── Refresh helpers ───────────────────────────────────────────────────────

    def _refresh_all(self):
        self._refresh_recipients_table()
        self._refresh_encrypt_checkboxes()
        self._refresh_audit_table()

    def _refresh_recipients_table(self):
        devices = self.db.query(OfflineDevice).all()
        self.recip_table.setRowCount(len(devices))
        for row, d in enumerate(devices):
            is_me = d.device_id == self.active_dev_id
            name  = f"⭐ {d.device_name}  (this device)" if is_me else d.device_name
            self.recip_table.setItem(row, 0, QTableWidgetItem(d.device_id))
            self.recip_table.setItem(row, 1, QTableWidgetItem(name))
            status = QTableWidgetItem(d.registration_status)
            status.setForeground(
                QColor("#16a34a") if d.registration_status == "APPROVED" else QColor("#dc2626")
            )
            self.recip_table.setItem(row, 2, status)

    def _refresh_encrypt_checkboxes(self):
        while self.recip_check_layout.count():
            item = self.recip_check_layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        self.recip_checkboxes = {}

        devices = (
            self.db.query(OfflineDevice)
            .filter(OfflineDevice.registration_status == "APPROVED")
            .all()
        )
        if not devices:
            self.recip_check_layout.addWidget(
                QLabel("No recipients yet. Import a key file from the recipient in 'My Device' tab.")
            )
            return

        for d in devices:
            if d.device_id == self.active_dev_id:
                lbl = QLabel(f"  ✅  {d.device_name}  ({d.device_id})   — always included (this device)")
                lbl.setStyleSheet("color:#2563eb; font-weight:bold; padding:4px 8px;")
                self.recip_check_layout.addWidget(lbl)
            else:
                cb = QCheckBox(f"  {d.device_name}   ({d.device_id})")
                cb.setChecked(True)
                cb.setStyleSheet("padding:4px 8px;")
                self.recip_checkboxes[d.device_id] = cb
                self.recip_check_layout.addWidget(cb)

    def _refresh_audit_table(self):
        logs = (
            self.db.query(OfflineAuditLog)
            .order_by(OfflineAuditLog.sequence_id.desc())
            .limit(200)
            .all()
        )
        self.audit_table.setRowCount(len(logs))
        green = {"SUCCESS", "APPROVED", "INITIALIZED"}
        for row, lg in enumerate(logs):
            ts = str(getattr(lg, "timestamp", ""))[:19]
            self.audit_table.setItem(row, 0, QTableWidgetItem(str(lg.sequence_id)))
            self.audit_table.setItem(row, 1, QTableWidgetItem(lg.event_type))
            self.audit_table.setItem(row, 2, QTableWidgetItem(lg.device_id[:28]))
            result_item = QTableWidgetItem(lg.result)
            result_item.setForeground(
                QColor("#16a34a") if any(g in lg.result for g in green) else QColor("#dc2626")
            )
            self.audit_table.setItem(row, 3, result_item)
            self.audit_table.setItem(row, 4, QTableWidgetItem(ts))
