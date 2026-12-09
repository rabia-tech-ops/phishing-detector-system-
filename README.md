# Phishing Detection System (PDS)

A C++ based cybersecurity web application that detects potentially suspicious URLs using rule-based heuristic analysis.

## About the Project

The Phishing Detection System analyzes website URLs and identifies potential phishing indicators.

It calculates a risk score and displays a verdict, detected indicators, and safety recommendations.

## Key Features

- URL analysis and risk scoring
- Suspicious keyword detection
- IP address detection
- URL shortener detection
- HTTP protocol checking
- Suspicious character detection
- Risk classification
- Safety recommendations

## Technologies Used

| Technology | Purpose |
|---|---|
| C++ | Detection logic |
| Crow | Web framework |
| CMake | Build configuration |
| vcpkg | Dependency management |
| HTML/CSS | User interface |

## How It Works

1. User enters a website URL.
2. The server receives the URL.
3. The detection engine checks configured indicators.
4. Risk points are calculated.
5. A verdict and safety recommendations are displayed.

## Project Architecture

The application uses standalone rule-based heuristic assessment. It does not require a database or store submitted URLs.

## Project Information

- **Project:** Phishing Detection System
- **Language:** C++
- **Framework:** Crow
- **Build System:** CMake
- **Detection Method:** Rule-Based Heuristic Analysis

**Academic Software Engineering Project**
