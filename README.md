# 🛡️ PhishShield
### AI-Driven Phishing & Deepfake Detection System with WhatsApp Bot Integration

PhishShield is an AI-powered security system designed to detect phishing attempts, malicious URLs, suspicious messages, and AI-generated or manipulated media through a WhatsApp-based interface.

It combines machine learning, threat intelligence APIs, and AI media detection to help users identify potential digital threats. The system also includes a multilingual voice assistant that enables users to interact with the security assistant using voice messages.

---

## 🚨 Problem Statement

Phishing attacks, malicious links, and AI-generated deepfake media are becoming increasingly difficult to identify.

Traditional security tools often require users to visit separate websites or applications to verify suspicious content.

PhishShield addresses this problem by providing a unified WhatsApp-based security assistant that analyzes different types of digital content and delivers understandable security reports.

---

## ✨ Key Features

### Phase 1 – Phishing & Suspicious Media Detection

- **Phishing URL Detection:** Machine learning-based classification of suspicious URLs.
- **Threat Intelligence:** Integration with VirusTotal API to check URLs and domains against threat intelligence.
- **Text Analysis:** Detection of potentially suspicious or phishing-related messages.
- **QR Code Scanning:** Extracts URLs embedded in QR codes for security analysis.
- **Image & Screenshot Analysis:** Extracts text from images using OCR and analyzes suspicious content.
- **PDF Analysis:** Extracts links and text from PDF documents for inspection.
- **AI Media Detection:** Uses Hive API to analyze suspicious audio and video content.
- **WhatsApp Bot Integration:** Allows users to submit content and receive analysis through a conversational interface.

### Phase 2 – Multilingual AI Voice Assistant

- Accepts WhatsApp voice messages.
- Converts voice input into text using Whisper.cpp.
- Generates conversational responses using Groq AI.
- Supports English, Tamil, Hindi, and Malayalam response options.
- Converts generated responses into speech using Piper TTS.
- Processes audio using FFmpeg for WhatsApp-compatible delivery.
- Provides a more accessible and conversational security assistant experience.

---

## 🏗️ System Architecture

```mermaid
flowchart TD
    A[User] --> B[WhatsApp Interface]
    B --> C[Flask Backend / Webhook]

    C --> D[Content Processing]

    D --> E[URL & Text Analysis]
    D --> F[Image & QR Analysis]
    D --> G[PDF Extraction]
    D --> H[Audio & Video Analysis]

    E --> I[ML Phishing Classifier]
    E --> J[VirusTotal API]
    F --> K[OpenCV & OCR]
    G --> L[Document Extraction]
    H --> M[Hive AI Detection]

    I --> N[Analysis & Risk Assessment]
    J --> N
    K --> N
    L --> N
    M --> N

    N --> O[WhatsApp Security Report]
    O --> B

    B --> P[Voice Assistant - Phase 2]
    P --> Q[Whisper.cpp]
    Q --> R[Groq AI]
    R --> S[Piper TTS & FFmpeg]
    S --> B
```

---

## 🔄 Working Flow

1. The user forwards a suspicious URL, message, image, QR code, PDF, audio, or video through WhatsApp.
2. The Flask backend receives the input through the messaging webhook.
3. The system identifies the content type and processes it using the appropriate detection pipeline.
4. Machine learning models and external security APIs analyze the content.
5. The system generates a security assessment based on the available analysis.
6. The result is delivered to the user through WhatsApp.

For voice interaction:

1. The user sends a voice message.
2. Whisper.cpp converts speech into text.
3. Groq AI generates a conversational response.
4. Piper TTS generates spoken audio.
5. FFmpeg converts the audio into a suitable format.
6. The voice response is sent back through WhatsApp.

---

## 🛠️ Technology Stack

| Component | Technology |
|---|---|
| Backend | Python, Flask |
| Messaging Interface | WhatsApp API / Twilio WhatsApp Sandbox |
| Phishing Detection | Machine Learning |
| NLP | DistilBERT |
| Threat Intelligence | VirusTotal API |
| Image Processing | OpenCV |
| OCR | Text extraction from images |
| AI Media Detection | Hive API |
| Speech Recognition | Whisper.cpp |
| Conversational AI | Groq API |
| Text-to-Speech | Piper TTS |
| Audio Processing | FFmpeg |
| Deployment | AWS EC2 |
| HTTPS Reverse Proxy | Caddy |
| Domain | DuckDNS |

---

## 🧠 Detection Approach

PhishShield uses a combination of automated analysis methods:

- **Machine Learning Classification:** Evaluates URLs and classifies them based on learned phishing patterns.
- **Threat Intelligence Verification:** Uses VirusTotal to check for known malicious indicators.
- **Text Analysis:** Examines suspicious message content.
- **Content Extraction:** Extracts information from QR codes, screenshots, images, and PDFs before analysis.
- **AI Media Detection:** Uses Hive API to evaluate audio and video for signs of AI-generated or manipulated content.

The results from the available analysis components are combined to produce an understandable response for the user.

---

## 📂 Project Modules

```text
PhishShield
│
├── WhatsApp Integration
│   ├── Message Handling
│   ├── Webhook Processing
│   └── Media Download
│
├── Phishing Detection
│   ├── URL Classification
│   ├── Threat Intelligence
│   └── Text Analysis
│
├── Content Processing
│   ├── QR Code Extraction
│   ├── Image & OCR Processing
│   └── PDF Analysis
│
├── AI Media Detection
│   ├── Audio Analysis
│   └── Video Analysis
│
└── Voice Assistant
    ├── Speech-to-Text
    ├── AI Response Generation
    ├── Text-to-Speech
    └── Audio Conversion
```

*The directory tree is a logical module overview, not necessarily the exact current source-code layout.*

---

## ☁️ Deployment

The application has been deployed on AWS EC2 with HTTPS support using Caddy and a DuckDNS domain.

The Flask backend handles incoming requests and coordinates the detection and voice-processing pipelines.

---

## 🔐 Security Considerations

- API credentials should be stored in environment variables.
- Never commit API keys, tokens, passwords, or private user data to GitHub.
- Suspicious links and media should be handled carefully.
- Detection results should be treated as security assessments, not absolute guarantees.
- External API availability and limitations may affect analysis.

---

## 🎯 Project Objective

To build an accessible, AI-powered security assistant that helps users identify phishing attempts and suspicious digital media through a familiar messaging platform, while improving accessibility through multilingual voice interaction.


⭐ If you find this project interesting, consider giving the repository a star!
