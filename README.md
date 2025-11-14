# Emailizer  
### Email Header Forensics & Threat Analysis Toolkit  

Emailizer is a forensic analysis tool designed to evaluate raw email headers and identify signs of spoofing, phishing, social-engineering attempts, routing anomalies, and domain-level inconsistencies.  

Email header analysis often requires specialized knowledge; this project automates the process and provides a clear, operator-friendly interface suitable for security analysts, incident response teams, and technical learners.

---

## ⚡ Key Features  
- **Full email header parsing** including Received chains, authentication fields, and metadata  
- **High-accuracy detection engine** with weighted rule-based scoring  
- **SPF / DKIM / DMARC verification**  
- **DNS resolution (MX / A) & Reverse DNS lookups**  
- **Routing path reconstruction** from all Received headers  
- **Suspicious TLD & punycode detection**  
- **Dangerous attachment type inspection**  
- **URL extraction & risk evaluation**  
- **Clear threat classification** (Low / Medium / High)  
- **Vertical neon threat bar indicator (no numbers)**  
- **Color-coded indicators** for Spoofing, Phishing, Social Engineering, Domain Integrity & URL Risk  
- **Clean forensic dashboard UI** with dark/light mode  
- **Timeline panel & routing hop viewer**  

---

## 🛠️ Technology Stack  
**Frontend:**  
- HTML  
- CSS  
- JavaScript  

**Backend:**  
- Node.js  
- Express  
- DNS module for MX / A / RDNS  
- IP-API for geolocation  
- Custom rule-based threat scoring engine  

---

## 📌 Project Structure  
```
emailizer/
│
├── backend/
│   ├── app.js
│   ├── utils/
│   │   └── parser.js
│   └── package.json
│
└── frontend/
    ├── index.html
    ├── style.css
    └── script.js
```

---

## 🚀 Running the Project  

### 1. Install backend dependencies  
```sh
cd backend
npm install
node app.js
```

Backend runs at:
```
http://localhost:5000
```

---

### 2. Serve the frontend  
Use any HTTP server:

#### Option A — Python  
```sh
cd frontend
python3 -m http.server 8000
```

Open:
```
http://localhost:8000
```

---

## 🔍 How It Works  

### 1. **Header Parsing**  
Extracts:
- From / To / Reply-To  
- Return-Path  
- Message-ID  
- Authentication-Results  
- DKIM signature  
- All “Received” headers  

### 2. **DNS & RDNS Validation**  
Checks:
- MX  
- A  
- RDNS  
- TLD reputation  
- punycode  

### 3. **Threat Engine**  
Evaluates:
- Authentication failures  
- Identity mismatches  
- Routing anomalies  
- Suspicious keyword triggers  
- Domain reputation  
- Attachment and URL risk  

### 4. **Threat Classification**  
Categories:
- **LOW**  
- **MEDIUM**  
- **HIGH**

---

## 📊 UI Overview  
- Left panel: Input, metadata, timeline  
- Right panel: Threat bar, indicators, hops  

---

## 🧩 Future Enhancements  
- VirusTotal integration  
- WHOIS age checks  
- PDF reporting  
- Historical logging  

---

## 👤 Author  
**Aditya V**
