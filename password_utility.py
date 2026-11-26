import math
import re
import secrets
import string
import tkinter as tk
from tkinter import messagebox, ttk


def analyze_password(password: str) -> dict:
    if not password:
        return {"score": "Empty", "entropy_bits": 0, "feedback": ["Password cannot be empty."], "color": "#A0A0A0"}

    has_lower = any(c in string.ascii_lowercase for c in password)
    has_upper = any(c in string.ascii_uppercase for c in password)
    has_digit = any(c in string.digits for c in password)
    has_special = any(c in string.punctuation for c in password)

    pool_size = sum([26 if has_lower else 0, 26 if has_upper else 0, 10 if has_digit else 0, len(string.punctuation) if has_special else 0])
    entropy = len(password) * math.log2(pool_size) if pool_size > 0 else 0

    feedback = []
    if len(password) < 12: feedback.append("• Increase length to 12+ characters.")
    if not has_lower: feedback.append("• Add lowercase letters.")
    if not has_upper: feedback.append("• Add uppercase letters.")
    if not has_digit: feedback.append("• Add numbers.")
    if not has_special: feedback.append("• Add special characters.")
    if re.search(r"(.)\1\1", password): feedback.append("• Avoid repeating characters 3+ times.")
    if "123" in password or "abc" in password.lower(): feedback.append("• Avoid common sequential patterns.")

    if entropy >= 80 and len(password) >= 14:
        return {"score": "Excellent (Very Strong)", "entropy_bits": round(entropy, 1), "feedback": ["✓ Password is exceptionally secure!"], "color": "#2e7d32"}
    elif entropy >= 60 and len(password) >= 12:
        return {"score": "Strong", "entropy_bits": round(entropy, 1), "feedback": ["✓ Good job! Secure password."], "color": "#43a047"}
    elif entropy >= 40 and len(password) >= 8:
        return {"score": "Moderate / Fair", "entropy_bits": round(entropy, 1), "feedback": feedback if feedback else ["Add length for more safety."], "color": "#f57c00"}
    else:
        return {"score": "Weak", "entropy_bits": round(entropy, 1), "feedback": feedback, "color": "#d32f2f"}

def generate_secure_password(length: int, include_special: bool) -> str:
    lowercase, uppercase, digits = string.ascii_lowercase, string.ascii_uppercase, string.digits
    special = string.punctuation if include_special else ""
    all_chars = lowercase + uppercase + digits + special
    
    password = [secrets.choice(lowercase), secrets.choice(uppercase), secrets.choice(digits)]
    if include_special: password.append(secrets.choice(special))
    
    password.extend(secrets.choice(all_chars) for _ in range(length - len(password)))
    secrets.SystemRandom().shuffle(password)
    return "".join(password)


class PasswordApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Cybersecurity Lab: Password Vault Utility")
        self.root.geometry("520x600")
        self.root.configure(bg="#f5f5f7")
        
        style = ttk.Style()
        style.theme_use('clam')
        
       
        header = tk.Label(root, text="Password Strength Analyzer & Generator", bg="#1e293b", fg="white", font=("Arial", 14, "bold"), pady=12)
        header.pack(fill=tk.X)

        
        gen_frame = tk.LabelFrame(root, text=" 🔑 Secure Generator ", font=("Arial", 11, "bold"), bg="#f5f5f7", padx=15, pady=10)
        gen_frame.pack(fill=tk.X, padx=15, pady=10)
        
        tk.Label(gen_frame, text="Password Length:", bg="#f5f5f7", font=("Arial", 10)).grid(row=0, column=0, sticky="w", pady=5)
        self.length_spin = tk.Spinbox(gen_frame, from_=8, to=64, width=5, font=("Arial", 10))
        self.length_spin.delete(0, "end")
        self.length_spin.insert(0, "16")
        self.length_spin.grid(row=0, column=1, sticky="w", padx=5)
        
        self.special_var = tk.BooleanVar(value=True)
        tk.Checkbutton(gen_frame, text="Include Symbols (!@#$)", variable=self.special_var, bg="#f5f5f7", font=("Arial", 10)).grid(row=0, column=2, padx=20)
        
        gen_btn = tk.Button(gen_frame, text="Generate Secure Password", bg="#2563eb", fg="white", font=("Arial", 10, "bold"), relief="flat", command=self.handle_generation)
        gen_btn.grid(row=1, column=0, columnspan=3, sticky="ew", pady=10)

       
        input_frame = tk.LabelFrame(root, text=" 🔍 Real-Time Analyzer ", font=("Arial", 11, "bold"), bg="#f5f5f7", padx=15, pady=10)
        input_frame.pack(fill=tk.X, padx=15, pady=5)
        
        tk.Label(input_frame, text="Type or Paste Password:", bg="#f5f5f7", font=("Arial", 10)).pack(anchor="w")
        
        
        self.password_var = tk.StringVar()
        self.password_var.trace_add("write", self.handle_analysis)
        
        self.password_entry = tk.Entry(input_frame, textvariable=self.password_var, font=("Consolas", 12), bd=2, relief="groove")
        self.password_entry.pack(fill=tk.X, pady=5)
        
       
        copy_btn = tk.Button(input_frame, text="📋 Copy Password to Clipboard", bg="#475569", fg="white", font=("Arial", 9), relief="flat", command=self.copy_to_clipboard)
        copy_btn.pack(anchor="e", pady=2)

      
        self.score_label = tk.Label(root, text="Score: Empty", font=("Arial", 13, "bold"), bg="#f5f5f7", fg="#A0A0A0")
        self.score_label.pack(pady=5)
        
        self.entropy_label = tk.Label(root, text="Entropy: 0 bits", font=("Arial", 10, "italic"), bg="#f5f5f7", fg="#475569")
        self.entropy_label.pack()
        
       
        tk.Label(root, text="Vulnerability & Security Feedback:", bg="#f5f5f7", font=("Arial", 10, "bold")).pack(anchor="w", padx=15, pady=(10, 2))
        self.feedback_box = tk.Text(root, height=8, width=55, font=("Arial", 10), bg="white", state="disabled", bd=1, relief="solid")
        self.feedback_box.pack(padx=15, pady=5, fill=tk.BOTH, expand=True)

    def handle_generation(self):
        try:
            length = int(self.length_spin.get())
            secure_pass = generate_secure_password(length, self.special_var.get())
            self.password_entry.delete(0, tk.END)
            self.password_entry.insert(0, secure_pass)
        except ValueError:
            messagebox.showerror("Error", "Please input a valid number for password length.")

    def handle_analysis(self, *args):
        current_password = self.password_var.get()
        metrics = analyze_password(current_password)
        
      
        self.score_label.config(text=f"Score: {metrics['score']}", fg=metrics['color'])
        self.entropy_label.config(text=f"Shannon Entropy Score: {metrics['entropy_bits']} bits")
        
        
        self.feedback_box.config(state="normal")
        self.feedback_box.delete("1.0", tk.END)
        for tip in metrics['feedback']:
            self.feedback_box.insert(tk.END, f"{tip}\n")
        self.feedback_box.config(state="disabled")

    def copy_to_clipboard(self):
        text = self.password_entry.get()
        if text:
            self.root.clipboard_clear()
            self.root.clipboard_append(text)
            messagebox.showinfo("Success", "Password copied cleanly to your clipboard!")
        else:
            messagebox.showwarning("Empty", "Nothing to copy yet! Generate or type a password.")

if __name__ == "__main__":
    app_window = tk.Tk()
    app = PasswordApp(app_window)
    app_window.mainloop()
