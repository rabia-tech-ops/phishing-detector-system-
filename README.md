# 🛡️ Phishing Detection System (PDS)

<p align="center">
  <img src="pds-homepage.png" alt="PDS Homepage" width="850">
</p>

<p align="center">
  **Detect Phishing. Browse Safely.**
  <br>
  A C++ based web application that identifies potentially suspicious URLs using rule-based heuristic analysis.
</p>

## 📸 Application Screenshots

### 1. Homepage

The main interface where users enter a website URL for analysis.

![PDS Homepage](pds-homepage.png)

### 2. URL Analysis Result

The system displays the risk score, verdict, detected indicators, and safety recommendation.

![PDS Scan Result](pds-scan-result.png)

## ✨ Key Features

- URL analysis and risk scoring.
- Suspicious keyword detection.
- IP address-based URL detection.
- URL shortener detection.
- HTTP protocol checking.
- Punycode and suspicious character detection.
- Risk classification and verdict generation.
- Safety recommendations.

## ⚙️ Technologies Used

- C++
- Crow C++ Web Framework
- CMake
- vcpkg
- HTML and CSS

## 🔍 How It Works

1. User enters a website URL.
2. The browser sends the URL to the server.
3. The detection engine checks configured rule-based indicators.
4. Risk points are calculated.
5. A verdict is generated.
6. The result and safety recommendations are displayed.

## 🧠 Detection Method

The system uses standalone rule-based heuristic assessment. It does not require a database or store submitted URLs.

## 👩‍💻 Project Information

**Project:** Phishing Detection System  
**Language:** C++  
**Framework:** Crow  
**Build System:** CMake  
**Dependency Manager:** vcpkg  
**Project Type:** Cybersecurity Web Application

---

<p align="center">Developed as an academic Software Engineering project.</p>
