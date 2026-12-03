"""Offline Standalone Application Launcher for DocFortress.

Launches the Desktop GUI for air-gapped cryptographic document access control,
device registration, offline packaging, decryption, and tamper-evident audit logging.
"""

import sys
import os
from pathlib import Path

# Ensure root directory is in sys.path
BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))


def run_pyside_gui():
    """Launch the PySide6 Desktop GUI."""
    try:
        from PySide6.QtWidgets import QApplication
        from offline.app.ui.main_window import MainWindow

        app = QApplication(sys.argv)
        app.setApplicationName("DocFortress Offline Security")
        window = MainWindow()
        window.show()
        print("[+] DocFortress Offline GUI running (PySide6)...")
        sys.exit(app.exec())
    except ImportError:
        print("[!] PySide6 not installed. Falling back to Tkinter GUI...")
        run_tkinter_gui()
    except Exception as e:
        print(f"[!] PySide6 failed to start ({e}). Falling back to Tkinter GUI...")
        run_tkinter_gui()


def run_tkinter_gui():
    """Lightweight Tkinter GUI fallback if PySide6/Qt is unavailable."""
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
    import json

    from offline.app.database.connection import init_offline_db, get_offline_db
    from offline.app.database.models import OfflineDevice, OfflineAuditLog
    from offline.app.security.device_keys import DeviceKeyManager
    from offline.app.services.offline_packager import OfflinePackagingService
    from offline.app.services.audit_service import HashLinkedAuditService
    from shared.crypto.signatures import (
        generate_ed25519_keypair,
        ed25519_private_to_bytes,
        ed25519_private_from_bytes,
        ed25519_public_to_bytes,
    )
    from shared.crypto.key_exchange import (
        generate_x25519_keypair,
        x25519_private_to_bytes,
        x25519_private_from_bytes,
    )
    from shared.utils.serialization import b64encode_str, b64decode_str
    from pathlib import Path

    _KEYS_DIR = Path(__file__).resolve().parent / "data" / "offline"
    _OWNER_KEY_FILE = _KEYS_DIR / "owner_signing_key.json"
    _DEVICE_KEY_FILE = _KEYS_DIR / "primary_device_key.json"
    _KEYS_DIR.mkdir(parents=True, exist_ok=True)

    # --- Load or create persistent owner keys ---
    if _OWNER_KEY_FILE.exists():
        with open(_OWNER_KEY_FILE, "r", encoding="utf-8") as _f:
            _ok = json.load(_f)
        owner_sign_priv = ed25519_private_from_bytes(b64decode_str(_ok["private_key"]))
        owner_id = _ok.get("owner_id", "OWNER-ADMIN-01")
    else:
        owner_sign_priv, _owner_pub = generate_ed25519_keypair()
        owner_id = "OWNER-ADMIN-01"
        with open(_OWNER_KEY_FILE, "w", encoding="utf-8") as _f:
            json.dump({
                "owner_id": owner_id,
                "private_key": b64encode_str(ed25519_private_to_bytes(owner_sign_priv)),
                "public_key": b64encode_str(ed25519_public_to_bytes(owner_sign_priv.public_key())),
            }, _f, indent=2)

    # --- Load or create persistent device keys ---
    if _DEVICE_KEY_FILE.exists():
        with open(_DEVICE_KEY_FILE, "r", encoding="utf-8") as _f:
            _dk = json.load(_f)
        active_dev_id = _dk["device_id"]
        _dev_name = _dk.get("device_name", "Local-Field-Laptop")
        active_dev_sign_priv = ed25519_private_from_bytes(b64decode_str(_dk["sign_private_key"]))
        active_dev_enc_priv = x25519_private_from_bytes(b64decode_str(_dk["enc_private_key"]))
    else:
        from shared.utils.identifiers import generate_device_id
        active_dev_id = generate_device_id()
        _dev_name = "Local-Field-Laptop"
        active_dev_sign_priv, _ = generate_ed25519_keypair()
        active_dev_enc_priv, _ = generate_x25519_keypair()
        with open(_DEVICE_KEY_FILE, "w", encoding="utf-8") as _f:
            json.dump({
                "device_id": active_dev_id,
                "device_name": _dev_name,
                "sign_private_key": b64encode_str(ed25519_private_to_bytes(active_dev_sign_priv)),
                "enc_private_key": b64encode_str(x25519_private_to_bytes(active_dev_enc_priv)),
            }, _f, indent=2)

    # --- Initialize database and ensure primary device is enrolled ---
    init_offline_db()
    db = get_offline_db()

    existing = db.query(OfflineDevice).filter(OfflineDevice.device_id == active_dev_id).first()
    if not existing:
        req = DeviceKeyManager.export_registration_request(
            active_dev_id, _dev_name, active_dev_sign_priv, active_dev_enc_priv.public_key()
        )
        cert = DeviceKeyManager.approve_device_registration(req, owner_id, owner_sign_priv)
        d = OfflineDevice(
            device_id=active_dev_id,
            device_name=_dev_name,
            public_sign_key=req.public_sign_key,
            public_enc_key=req.public_enc_key,
            registration_status="APPROVED",
            owner_certificate_signature=cert.owner_signature,
        )
        db.add(d)
        db.commit()

    root = tk.Tk()
    root.title("DocFortress - Air-Gapped Document Security (Offline)")
    root.geometry("950x650")

    # Header
    hdr = tk.Frame(root, bg="#0f172a", pady=10, padx=15)
    hdr.pack(fill="x")
    tk.Label(hdr, text="🛡️ DocFortress Offline Security", font=("Segoe UI", 13, "bold"), fg="white", bg="#0f172a").pack(side="left")
    tk.Label(hdr, text=f"Active Device: {active_dev_id} | Air-Gapped Mode", font=("Segoe UI", 9), fg="#94a3b8", bg="#0f172a").pack(side="right")

    notebook = ttk.Notebook(root)
    notebook.pack(fill="both", expand=True, padx=10, pady=10)

    # Tab 1: Devices
    tab_dev = ttk.Frame(notebook)
    notebook.add(tab_dev, text="1. Devices & Approvals")

    def refresh_devices():
        for item in dev_tree.get_children():
            dev_tree.delete(item)
        for dev in db.query(OfflineDevice).all():
            dev_tree.insert("", "end", values=(dev.device_id, dev.device_name, dev.registration_status, dev.public_sign_key[:20] + "..."))

    def add_sim_device():
        import secrets
        name = f"Terminal-{secrets.token_hex(2).upper()}"
        d_id, s_priv, e_priv = DeviceKeyManager.create_device_identity(name)
        req = DeviceKeyManager.export_registration_request(d_id, name, s_priv, e_priv.public_key())
        cert = DeviceKeyManager.approve_device_registration(req, owner_id, owner_sign_priv)
        d = OfflineDevice(
            device_id=d_id,
            device_name=name,
            public_sign_key=req.public_sign_key,
            public_enc_key=req.public_enc_key,
            registration_status="APPROVED",
            owner_certificate_signature=cert.owner_signature,
        )
        db.add(d)
        db.commit()
        refresh_devices()
        messagebox.showinfo("Success", f"Device {d_id} ({name}) registered and approved!")

    t1_btn_frame = tk.Frame(tab_dev, pady=5)
    t1_btn_frame.pack(fill="x")
    tk.Button(t1_btn_frame, text="➕ Register New Simulated Device", command=add_sim_device, bg="#2563eb", fg="white", padx=10, pady=4).pack(side="left")
    tk.Button(t1_btn_frame, text="🔄 Refresh Devices", command=refresh_devices, padx=10, pady=4).pack(side="left", padx=5)

    dev_tree = ttk.Treeview(tab_dev, columns=("ID", "Name", "Status", "Public Key"), show="headings", height=15)
    for col in ("ID", "Name", "Status", "Public Key"):
        dev_tree.heading(col, text=col)
    dev_tree.pack(fill="both", expand=True, pady=5)

    # Tab 2: Packaging
    tab_pkg = ttk.Frame(notebook)
    notebook.add(tab_pkg, text="2. Package & Encrypt Document")

    pkg_file_var = tk.StringVar()

    def browse_pkg_file():
        fn = filedialog.askopenfilename(title="Select Document", filetypes=[("All Files", "*.*")])
        if fn:
            pkg_file_var.set(fn)

    tk.Label(tab_pkg, text="Select Confidential Document:", font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(10, 2))
    p_row = tk.Frame(tab_pkg)
    p_row.pack(fill="x", pady=2)
    tk.Entry(p_row, textvariable=pkg_file_var, font=("Segoe UI", 9)).pack(side="left", fill="x", expand=True, padx=(0, 5))
    tk.Button(p_row, text="Browse...", command=browse_pkg_file).pack(side="right")

    pkg_log_text = tk.Text(tab_pkg, height=12, font=("Consolas", 9))

    def do_package():
        src = pkg_file_var.get().strip()
        if not src or not os.path.isfile(src):
            messagebox.showerror("Error", "Please select a valid document file.")
            return

        approved = [d.device_id for d in db.query(OfflineDevice).filter(OfflineDevice.registration_status == "APPROVED").all()]
        if not approved:
            messagebox.showerror("Error", "No approved devices exist. Register one in Tab 1.")
            return

        out_dir = filedialog.askdirectory(title="Select Output Directory for .secure Package")
        if not out_dir:
            return

        with open(src, "rb") as f:
            b = f.read()

        pkg, out_path = OfflinePackagingService.create_package(
            db=db,
            document_bytes=b,
            filename=Path(src).name,
            owner_id=owner_id,
            owner_sign_priv=owner_sign_priv,
            authorized_device_ids=approved,
            output_dir=out_dir,
        )

        msg = f"[+] Package created successfully!\nPackage ID: {pkg.package_id}\nDocument ID: {pkg.document_id}\nSaved to: {out_path}\nAuthorized Devices: {', '.join(approved)}\n"
        pkg_log_text.delete("1.0", "end")
        pkg_log_text.insert("end", msg)
        messagebox.showinfo("Success", f"Package saved to:\n{out_path}")

    tk.Button(tab_pkg, text="🔒 Encrypt Document & Export .secure Package", command=do_package, bg="#059669", fg="white", font=("Segoe UI", 10, "bold"), pady=8).pack(fill="x", pady=10)
    pkg_log_text.pack(fill="both", expand=True, pady=5)

    # Tab 3: Decryption
    tab_dec = ttk.Frame(notebook)
    notebook.add(tab_dec, text="3. Secure Decryption")

    dec_file_var = tk.StringVar()
    last_dec_bytes = [None]
    last_dec_name = ["decrypted_document.pdf"]

    def browse_dec_file():
        fn = filedialog.askopenfilename(title="Select .secure Package", filetypes=[("Secure Packages", "*.secure *.enc"), ("All Files", "*.*")])
        if fn:
            dec_file_var.set(fn)

    tk.Label(tab_dec, text="Select Encrypted .secure Package:", font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(10, 2))
    d_row = tk.Frame(tab_dec)
    d_row.pack(fill="x", pady=2)
    tk.Entry(d_row, textvariable=dec_file_var, font=("Segoe UI", 9)).pack(side="left", fill="x", expand=True, padx=(0, 5))
    tk.Button(d_row, text="Browse...", command=browse_dec_file).pack(side="right")

    custom_priv_var = tk.StringVar()
    tk.Label(tab_dec, text="Custom Recipient X25519 Private Key (Optional - leave blank to use device key):", font=("Segoe UI", 8), fg="#64748b").pack(anchor="w", pady=(6, 1))
    tk.Entry(tab_dec, textvariable=custom_priv_var, font=("Consolas", 8)).pack(fill="x", pady=2)

    dec_text = tk.Text(tab_dec, height=14, font=("Consolas", 9))
    save_dec_btn = tk.Button(tab_dec, text="💾 Save Decrypted Document To Disk...", state="disabled", bg="#059669", fg="white", font=("Segoe UI", 9, "bold"), pady=6)

    def save_dec_file():
        if not last_dec_bytes[0]:
            return
        out_fn = filedialog.asksaveasfilename(title="Save Decrypted Document", initialfile=last_dec_name[0], filetypes=[("All Files", "*.*")])
        if out_fn:
            with open(out_fn, "wb") as f:
                f.write(last_dec_bytes[0])
            messagebox.showinfo("Saved", f"Decrypted document saved to:\n{out_fn}")

    save_dec_btn.config(command=save_dec_file)

    def do_decrypt():
        src = dec_file_var.get().strip()
        if not src or not os.path.isfile(src):
            messagebox.showerror("Error", "Please select a valid .secure package file.")
            return

        with open(src, "rb") as f:
            pkg_bytes = f.read()

        c_priv = custom_priv_var.get().strip()
        if c_priv:
            try:
                from shared.crypto.key_exchange import x25519_private_from_bytes
                from shared.utils.serialization import b64decode_str
                d_enc_priv = x25519_private_from_bytes(b64decode_str(c_priv))
            except Exception as ex:
                messagebox.showerror("Error", f"Invalid Base64 X25519 private key: {ex}")
                return
        else:
            d_enc_priv = active_dev_enc_priv

        try:
            pt = OfflinePackagingService.decrypt_package_on_device(
                db=db,
                package_bytes=pkg_bytes,
                device_id=active_dev_id,
                device_enc_priv=d_enc_priv,
                device_sign_priv=active_dev_sign_priv,
            )
            last_dec_bytes[0] = pt
            orig = "document.pdf"
            try:
                pd = json.loads(pkg_bytes.decode("utf-8"))
                orig = pd.get("original_filename", "document.pdf")
            except Exception:
                pass
            last_dec_name[0] = f"decrypted_{orig}"
            save_dec_btn.config(state="normal", text=f"💾 Save Decrypted Document ({last_dec_name[0]})...")

            try:
                preview = pt.decode("utf-8")
            except Exception:
                preview = f"[Binary Document Data - {len(pt)} bytes]\n(PDF Magic: {pt[:5].decode('latin1', 'ignore')})"

            dec_text.delete("1.0", "end")
            dec_text.insert("end", f"=== DECRYPTED CONTENT ({len(pt)} bytes) ===\n\n{preview}")
            messagebox.showinfo("Success", f"Decryption succeeded on device {active_dev_id}!")
        except Exception as e:
            dec_text.delete("1.0", "end")
            dec_text.insert("end", f"[ACCESS DENIED]\n{str(e)}")
            messagebox.showerror("Access Denied", str(e))

    tk.Button(tab_dec, text="🔓 Verify Owner Signature & Decrypt Package", command=do_decrypt, bg="#2563eb", fg="white", font=("Segoe UI", 10, "bold"), pady=8).pack(fill="x", pady=10)
    save_dec_btn.pack(fill="x", pady=2)
    dec_text.pack(fill="both", expand=True, pady=5)

    # Tab 4: Audit
    tab_aud = ttk.Frame(notebook)
    notebook.add(tab_aud, text="4. Tamper-Evident Audit Trail")

    aud_status_lbl = tk.Label(tab_aud, text="Status: Click Verify to inspect chain", font=("Segoe UI", 10, "bold"))
    aud_status_lbl.pack(pady=5)

    def do_verify_audit():
        valid, msg, _ = HashLinkedAuditService.verify_audit_chain(db)
        if valid:
            aud_status_lbl.config(text=f"✅ {msg}", fg="#16a34a")
            messagebox.showinfo("Verified", f"Cryptographic audit chain intact.\n{msg}")
        else:
            aud_status_lbl.config(text=f"❌ {msg}", fg="#dc2626")
            messagebox.showerror("Tampering Detected", msg)

    tk.Button(tab_aud, text="🔍 Verify Hash-Chain Integrity", command=do_verify_audit, bg="#4f46e5", fg="white", font=("Segoe UI", 9, "bold"), padx=10, pady=5).pack(pady=5)

    def do_cleanup():
        from offline.app.database.models import OfflineDocument
        if not messagebox.askyesno("Confirm Cleanup",
            "Delete ALL audit logs, all documents, and all extra devices?\n"
            "Only the primary device will be kept. This cannot be undone."):
            return
        try:
            db.query(OfflineAuditLog).delete()
            db.query(OfflineDocument).delete()
            db.query(OfflineDevice).filter(OfflineDevice.device_id != active_dev_id).delete()
            db.commit()
            HashLinkedAuditService.record_event(
                db, device_id=owner_id, event_type="GENESIS",
                result="INITIALIZED", document_id="GENESIS_BLOCK"
            )
            refresh_devices()
            refresh_audit()
            messagebox.showinfo("Done", "Old records cleaned up. Fresh genesis block created.")
        except Exception as ex:
            messagebox.showerror("Error", f"Cleanup failed: {ex}")

    tk.Button(tab_aud, text="🧹 Clean Up Old Records", command=do_cleanup, bg="#b91c1c", fg="white", font=("Segoe UI", 9, "bold"), padx=10, pady=5).pack(pady=3)

    aud_tree = ttk.Treeview(tab_aud, columns=("Seq", "Event ID", "Device ID", "Event", "Result", "Prev Hash", "Event Hash"), show="headings", height=15)
    for c in ("Seq", "Event ID", "Device ID", "Event", "Result", "Prev Hash", "Event Hash"):
        aud_tree.heading(c, text=c)
        aud_tree.column(c, width=110)
    aud_tree.pack(fill="both", expand=True, pady=5)

    def refresh_audit():
        for i in aud_tree.get_children():
            aud_tree.delete(i)
        for l in db.query(OfflineAuditLog).order_by(OfflineAuditLog.sequence_id.desc()).all():
            aud_tree.insert("", "end", values=(l.sequence_id, l.event_id, l.device_id, l.event_type, l.result, l.previous_hash[:12] + "...", l.event_hash[:12] + "..."))

    refresh_devices()
    refresh_audit()

    root.mainloop()


if __name__ == "__main__":
    run_pyside_gui()
