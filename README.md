# 🛡️ PhishAlert+: Real-Time Phishing Link & Email Scanner

> **A modern, intelligent browser extension and backend API designed to detect phishing URLs, domain spoofing, and email threats.**

---

<div align="center">

[![Status](https://img.shields.io/badge/Status-Boilerplate-00C2FF?style=for-the-badge)](https://github.com/)
[![Platform](https://img.shields.io/badge/Platform-Chrome_Extension_V3-black?style=for-the-badge&logo=googlechrome)](https://github.com/)
[![Backend](https://img.shields.io/badge/Backend-FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![License](https://img.shields.io/badge/License-MIT-FFC107?style=for-the-badge)](LICENSE)

</div>

---

## 🌌 Overview

**PhishAlert+** is an advanced security application template engineered to safeguard users from credential phishing, social engineering attacks, and malicious links. It combines a lightweight browser extension that monitors active tab page elements with a machine-learning-assisted backend API that runs link classification, domain WHOIS verification, and safety scores.

### 🎨 Key Interfaces (Proposed)
* **Extension Popup UI**: Minimalist, glassmorphism modal showing safety status (Safe, Warning, Dangerous) and security metrics.
* **Malicious Redirection Blocker**: High-contrast safety warning page intercepting links that score high for phishing threats.
* **Security Logs Portal**: Dashboard listing previously checked links, flagged domains, and report statistics.

---

## 🛠️ Technology Stack (Boilerplate Template)

| Layer | Recommended Technology | Purpose & Context |
| :--- | :--- | :--- |
| **Extension Client** | HTML5, CSS3, JavaScript (ES6) | Chrome Extension Manifest V3 with secure popup windows. |
| **Background Thread** | Service Workers | Asynchronous page scanners checking URLs on load events. |
| **Detection Backend** | Python / FastAPI / Uvicorn | High-throughput REST API analyzing link metrics. |
| **Machine Learning** | Scikit-Learn / XGBoost | Classifier model trained on phishing indicators (e.g. subdomains count, SSL presence, domain age, redirect hops). |
| **Third-Party APIs** | Google Safe Browsing / VirusTotal | Secondary verification engines matching blacklists. |

---

## ✨ Features (Planned)

* 🔍 **Real-Time URL Extraction**: Service workers scan web elements for hidden redirects or obfuscated hyperlinks.
* 🏷️ **Domain Age Verification**: WHOIS lookup checkers verifying if a payment gateway domain was registered recently (high indicators of fraud).
* ✉️ **Email Header Analyzer**: Scans email metadata fields checking SPF, DKIM, and DMARC parameters for domain spoofing warnings.
* 🧪 **Safe Preview Container**: Sandbox iframe rendering dangerous links safely to verify visual elements before opening them.
* 🧠 **Offline ML Classification**: Fallback heuristic algorithms checking URL keywords (e.g., `login-update-paypal-support.com`) even during server timeouts.

---

## 📂 Suggested Directory Structure

```
phishalert/
├── extension/              # Browser extension files
│   ├── popup.html          # Extension window layout
│   ├── popup.css           # Modal custom styling
│   ├── popup.js            # Frontend action script
│   ├── background.js       # Manifest V3 service worker url watch scripts
│   └── manifest.json       # Extension configurations
├── api/                    # Classification backend
│   ├── main.py             # FastAPI router
│   ├── model.py            # ML model loader and evaluator
│   └── requirements.txt    # Python requirements
├── model_training/         # Data engineering notebooks and dataset csv dumps
└── README.md               # Documentation
```

---

## 🏁 Getting Started & Setup

### ⚙️ Prerequisites
* Google Chrome (or any Chromium browser supporting Manifest V3)
* Python 3.8+ (for API backend)

### 📥 Extension Installation

1. Clone the repository:
   ```bash
   git clone https://github.com/sahu0247/phishalert.git
   cd phishalert
   ```

2. Load the Extension in Chrome:
   - Open your browser and navigate to `chrome://extensions/`.
   - Toggle **Developer mode** (top-right corner).
   - Click **Load unpacked** (top-left corner).
   - Select the `extension/` directory.

### 🏃 Running the Backend API

1. Navigate to the api directory:
   ```bash
   cd api
   ```

2. Install backend dependencies:
   ```bash
   pip install -r requirements.txt
   ```

3. Launch the development server:
   ```bash
   uvicorn main:app --reload
   ```

4. The API documentation will be available at `http://127.0.0.1:8000/docs`.

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
