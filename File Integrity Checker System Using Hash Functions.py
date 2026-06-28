#!/usr/bin/env python3
"""
File Integrity Checker Using Hash Functions
============================================
Information Security Course Project

This application computes SHA-256 cryptographic hashes of files and compares
them against a stored baseline to detect unauthorized modifications.

Author: Course Project
Dependencies: Python 3.x standard library only (tkinter, hashlib, os)
"""

import hashlib
import os
import tkinter as tk
from tkinter import filedialog, messagebox, ttk


# ---------------------------------------------------------------------------
# Configuration Constants
# ---------------------------------------------------------------------------

# Read files in 4 KB chunks so large files don't freeze the GUI
CHUNK_SIZE = 4096

# Color palette for a clean, modern appearance
COLOR_BG = "#f0f2f5"           # Light gray background
COLOR_CARD = "#ffffff"         # White card panels
COLOR_PRIMARY = "#2563eb"      # Blue accent for buttons
COLOR_PRIMARY_HOVER = "#1d4ed8"
COLOR_TEXT = "#1e293b"         # Dark slate text
COLOR_MUTED = "#64748b"        # Secondary text
COLOR_SUCCESS = "#16a34a"      # Green for unchanged result
COLOR_SUCCESS_BG = "#dcfce7"
COLOR_DANGER = "#dc2626"       # Red for changed result
COLOR_DANGER_BG = "#fee2e2"
COLOR_NEUTRAL = "#94a3b8"      # Neutral status before comparison


# ---------------------------------------------------------------------------
# Cryptographic Hashing Functions
# ---------------------------------------------------------------------------

def compute_sha256(file_path: str) -> str:
    """
    Compute the SHA-256 hash of a file using chunked binary reads.

    SHA-256 produces a fixed 256-bit (32-byte) digest, displayed as a
    64-character hexadecimal string. Reading in chunks keeps memory usage
    low and prevents the GUI from freezing on large files.

    Args:
        file_path: Absolute or relative path to the file to hash.

    Returns:
        Lowercase hexadecimal SHA-256 hash string.

    Raises:
        OSError: If the file cannot be opened or read.
    """
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file_handle:
        # Read and update hash in 4096-byte blocks until EOF
        while True:
            chunk = file_handle.read(CHUNK_SIZE)
            if not chunk:
                break
            sha256.update(chunk)

    return sha256.hexdigest()


def normalize_hash(hash_value: str) -> str:
    """
    Normalize a hash string for case-insensitive comparison.

    Removes whitespace and converts to lowercase so users can paste
    hashes in uppercase or with accidental spaces.

    Args:
        hash_value: Raw hash string from user input or computation.

    Returns:
        Cleaned, lowercase hash string.
    """
    return hash_value.strip().lower()


# ---------------------------------------------------------------------------
# Sample Test File Creation
# ---------------------------------------------------------------------------

def create_sample_files() -> None:
    """
    Create two sample text files for immediate testing if they don't exist.

    - original.txt  : Baseline document with contract amount $50,000
    - modified.txt  : Tampered document with contract amount $50,001

    These files demonstrate how even a single-character change produces
    a completely different SHA-256 hash (avalanche effect).
    """
    samples = {
        "original.txt": (
            "Confidential Document: The contract amount is $50,000."
        ),
        "modified.txt": (
            "Confidential Document: The contract amount is $50,001."
        ),
    }

    script_dir = os.path.dirname(os.path.abspath(__file__))

    for filename, content in samples.items():
        filepath = os.path.join(script_dir, filename)
        if not os.path.exists(filepath):
            with open(filepath, "w", encoding="utf-8") as sample_file:
                sample_file.write(content)
            print(f"[Setup] Created sample file: {filepath}")


# ---------------------------------------------------------------------------
# Main GUI Application Class
# ---------------------------------------------------------------------------

class FileIntegrityCheckerApp:
    """
    Tkinter-based GUI for file integrity verification via SHA-256 hashing.

    Workflow:
        1. Browse and select a file  ->  hash is computed and displayed
        2. Save as Original Hash     ->  baseline stored in memory
        3. (Optional) Paste a known hash manually for comparison
        4. Check Integrity           ->  compare current hash vs baseline
    """

    def __init__(self, root: tk.Tk) -> None:
        """Initialize the main window and build all UI components."""
        self.root = root
        self.root.title("File Integrity Checker — SHA-256")
        self.root.geometry("720x520")
        self.root.minsize(640, 480)
        self.root.configure(bg=COLOR_BG)

        # --- Application State ---
        self.selected_file_path: str | None = None   # Path of browsed file
        self.current_hash: str = ""                 # Latest computed hash
        self.original_hash: str = ""                 # Saved baseline hash

        self._configure_styles()
        self._build_ui()

    # ------------------------------------------------------------------
    # UI Construction
    # ------------------------------------------------------------------

    def _configure_styles(self) -> None:
        """Configure ttk widget styles for a modern look."""
        style = ttk.Style()
        style.theme_use("clam")

        style.configure(
            "Primary.TButton",
            font=("Segoe UI", 10, "bold"),
            padding=(14, 8),
            background=COLOR_PRIMARY,
            foreground="white",
        )
        style.map(
            "Primary.TButton",
            background=[("active", COLOR_PRIMARY_HOVER)],
        )

        style.configure(
            "Secondary.TButton",
            font=("Segoe UI", 10),
            padding=(14, 8),
        )

        style.configure(
            "Card.TLabelframe",
            background=COLOR_CARD,
            relief="flat",
        )
        style.configure(
            "Card.TLabelframe.Label",
            font=("Segoe UI", 10, "bold"),
            foreground=COLOR_TEXT,
            background=COLOR_CARD,
        )

    def _build_ui(self) -> None:
        """Assemble all widgets into the main window layout."""
        # Outer padding container
        container = tk.Frame(self.root, bg=COLOR_BG, padx=24, pady=20)
        container.pack(fill=tk.BOTH, expand=True)

        # ---- Header ----
        header = tk.Frame(container, bg=COLOR_BG)
        header.pack(fill=tk.X, pady=(0, 16))

        tk.Label(
            header,
            text="File Integrity Checker",
            font=("Segoe UI", 18, "bold"),
            fg=COLOR_TEXT,
            bg=COLOR_BG,
        ).pack(anchor=tk.W)

        tk.Label(
            header,
            text="Detect file tampering using SHA-256 cryptographic hashing",
            font=("Segoe UI", 10),
            fg=COLOR_MUTED,
            bg=COLOR_BG,
        ).pack(anchor=tk.W, pady=(2, 0))

        # ---- Section 1: File Selection ----
        file_frame = ttk.LabelFrame(
            container, text="  Step 1 — Select File  ", style="Card.TLabelframe", padding=12
        )
        file_frame.pack(fill=tk.X, pady=(0, 12))

        file_inner = tk.Frame(file_frame, bg=COLOR_CARD)
        file_inner.pack(fill=tk.X)

        ttk.Button(
            file_inner,
            text="Browse File",
            style="Primary.TButton",
            command=self._browse_file,
        ).pack(side=tk.LEFT)

        self.file_label = tk.Label(
            file_inner,
            text="No file selected",
            font=("Segoe UI", 9),
            fg=COLOR_MUTED,
            bg=COLOR_CARD,
            anchor=tk.W,
        )
        self.file_label.pack(side=tk.LEFT, padx=(12, 0), fill=tk.X, expand=True)

        # ---- Section 2: Current Hash ----
        hash_frame = ttk.LabelFrame(
            container, text="  Step 2 — Current SHA-256 Hash  ", style="Card.TLabelframe", padding=12
        )
        hash_frame.pack(fill=tk.X, pady=(0, 12))

        hash_inner = tk.Frame(hash_frame, bg=COLOR_CARD)
        hash_inner.pack(fill=tk.X)

        self.hash_entry = tk.Entry(
            hash_inner,
            font=("Consolas", 10),
            fg=COLOR_TEXT,
            bg="#f8fafc",
            relief=tk.FLAT,
            highlightthickness=1,
            highlightbackground="#cbd5e1",
            highlightcolor=COLOR_PRIMARY,
            readonlybackground="#f8fafc",
        )
        self.hash_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=6, padx=(0, 8))
        self.hash_entry.config(state=tk.DISABLED)

        ttk.Button(
            hash_inner,
            text="Save as Original Hash",
            style="Secondary.TButton",
            command=self._save_original_hash,
        ).pack(side=tk.LEFT)

        # Baseline indicator label
        self.baseline_label = tk.Label(
            hash_frame,
            text="Baseline: (not saved yet)",
            font=("Segoe UI", 9),
            fg=COLOR_MUTED,
            bg=COLOR_CARD,
            anchor=tk.W,
        )
        self.baseline_label.pack(fill=tk.X, pady=(8, 0))

        # ---- Section 3: Manual Comparison ----
        compare_frame = ttk.LabelFrame(
            container,
            text="  Step 3 — Compare Against Known Hash (optional)  ",
            style="Card.TLabelframe",
            padding=12,
        )
        compare_frame.pack(fill=tk.X, pady=(0, 12))

        tk.Label(
            compare_frame,
            text="Paste a previously saved hash below, or use the baseline from Step 2:",
            font=("Segoe UI", 9),
            fg=COLOR_MUTED,
            bg=COLOR_CARD,
            anchor=tk.W,
        ).pack(fill=tk.X, pady=(0, 6))

        manual_inner = tk.Frame(compare_frame, bg=COLOR_CARD)
        manual_inner.pack(fill=tk.X)

        self.manual_hash_entry = tk.Entry(
            manual_inner,
            font=("Consolas", 10),
            fg=COLOR_TEXT,
            bg="#ffffff",
            relief=tk.FLAT,
            highlightthickness=1,
            highlightbackground="#cbd5e1",
            highlightcolor=COLOR_PRIMARY,
        )
        self.manual_hash_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=6, padx=(0, 8))

        ttk.Button(
            manual_inner,
            text="Check Integrity",
            style="Primary.TButton",
            command=self._check_integrity,
        ).pack(side=tk.LEFT)

        # ---- Section 4: Result Status ----
        self.status_frame = tk.Frame(container, bg=COLOR_NEUTRAL, pady=18)
        self.status_frame.pack(fill=tk.X, side=tk.BOTTOM, pady=(12, 0))

        self.status_label = tk.Label(
            self.status_frame,
            text="Awaiting integrity check…",
            font=("Segoe UI", 16, "bold"),
            fg="#ffffff",
            bg=COLOR_NEUTRAL,
        )
        self.status_label.pack()

    # ------------------------------------------------------------------
    # Event Handlers
    # ------------------------------------------------------------------

    def _browse_file(self) -> None:
        """
        Open a file dialog, compute SHA-256, and display the result.

        Uses askopenfilename so the user can pick any file type.
        Hash computation runs synchronously but uses chunked reads
        to remain responsive for large files.
        """
        file_path = filedialog.askopenfilename(
            title="Select a File to Hash",
            filetypes=[("All Files", "*.*"), ("Text Files", "*.txt")],
        )

        if not file_path:
            return  # User cancelled the dialog

        try:
            file_hash = compute_sha256(file_path)
        except OSError as error:
            messagebox.showerror(
                "File Error",
                f"Could not read the selected file:\n{error}",
            )
            return

        # Update application state
        self.selected_file_path = file_path
        self.current_hash = file_hash

        # Update UI: show truncated filename and full hash
        display_name = os.path.basename(file_path)
        self.file_label.config(text=display_name, fg=COLOR_TEXT)

        self._set_hash_entry(file_hash)

        # Reset status until user runs a comparison
        self._set_status("neutral", "File loaded — run an integrity check")

    def _save_original_hash(self) -> None:
        """
        Store the currently displayed hash as the baseline for comparison.

        The baseline lives in memory for this session. Users can also
        paste a hash manually in Step 3 for cross-session comparison.
        """
        if not self.current_hash:
            messagebox.showwarning(
                "No Hash Available",
                "Please browse and select a file first to generate a hash.",
            )
            return

        self.original_hash = self.current_hash

        # Show truncated hash in the baseline label for readability
        short_hash = f"{self.original_hash[:16]}…{self.original_hash[-8:]}"
        self.baseline_label.config(
            text=f"Baseline saved: {short_hash}",
            fg=COLOR_SUCCESS,
        )

        messagebox.showinfo(
            "Baseline Saved",
            "The current hash has been saved as the original baseline.\n\n"
            "Modify the file (or select a different one) and click "
            "'Check Integrity' to detect changes.",
        )

    def _check_integrity(self) -> None:
        """
        Compare the current file hash against the baseline or pasted hash.

        Priority:
            1. Hash pasted manually in Step 3 (if non-empty)
            2. Saved baseline from Step 2
        """
        if not self.selected_file_path:
            messagebox.showwarning(
                "No File Selected",
                "Please browse and select a file first.",
            )
            return

        # Re-compute hash from disk to catch changes since last browse
        try:
            live_hash = compute_sha256(self.selected_file_path)
        except OSError as error:
            messagebox.showerror(
                "File Error",
                f"Could not re-read the file:\n{error}",
            )
            return

        self.current_hash = live_hash
        self._set_hash_entry(live_hash)

        # Determine which hash to compare against
        manual_input = self.manual_hash_entry.get().strip()
        if manual_input:
            reference_hash = normalize_hash(manual_input)
        elif self.original_hash:
            reference_hash = normalize_hash(self.original_hash)
        else:
            messagebox.showwarning(
                "No Reference Hash",
                "Save a baseline hash (Step 2) or paste a known hash (Step 3) "
                "before checking integrity.",
            )
            return

        # Validate reference hash format (SHA-256 = exactly 64 hex chars)
        if len(reference_hash) != 64 or not all(
            c in "0123456789abcdef" for c in reference_hash
        ):
            messagebox.showerror(
                "Invalid Hash",
                "The reference hash must be a valid 64-character "
                "hexadecimal SHA-256 string.",
            )
            return

        # Perform the integrity comparison
        if normalize_hash(live_hash) == reference_hash:
            self._set_status("success", "✅ RESULT: UNCHANGED")
        else:
            self._set_status("danger", "❌ RESULT: CHANGED")

    # ------------------------------------------------------------------
    # UI Helper Methods
    # ------------------------------------------------------------------

    def _set_hash_entry(self, hash_value: str) -> None:
        """Update the read-only hash display entry."""
        self.hash_entry.config(state=tk.NORMAL)
        self.hash_entry.delete(0, tk.END)
        self.hash_entry.insert(0, hash_value)
        self.hash_entry.config(state=tk.DISABLED)

    def _set_status(self, status: str, message: str) -> None:
        """
        Update the prominent status banner at the bottom.

        Args:
            status:  'success' (green), 'danger' (red), or 'neutral' (gray)
            message: Text to display in the status label
        """
        color_map = {
            "success": (COLOR_SUCCESS_BG, COLOR_SUCCESS),
            "danger": (COLOR_DANGER_BG, COLOR_DANGER),
            "neutral": ("#e2e8f0", COLOR_MUTED),
        }
        bg_color, fg_color = color_map.get(status, color_map["neutral"])

        self.status_frame.config(bg=bg_color)
        self.status_label.config(text=message, bg=bg_color, fg=fg_color)


# ---------------------------------------------------------------------------
# Application Entry Point
# ---------------------------------------------------------------------------

def main() -> None:
    """
    Bootstrap the application: create sample files, then launch the GUI.
    """
    # Create test files so the app is ready to demo immediately
    create_sample_files()

    # Launch the Tkinter event loop
    root = tk.Tk()
    FileIntegrityCheckerApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
