from flask import Flask, request, jsonify
import requests
import os
import re
import tempfile
import joblib
from dotenv import load_dotenv
from PIL import Image
import pytesseract
import cv2
import numpy as np
from io import BytesIO

load_dotenv()
app = Flask(__name__)


# =========================================================
# CONFIGURATION
# =========================================================

VT_API_KEY = os.getenv("VT_API_KEY")
WHATSAPP_TOKEN = os.getenv("WHATSAPP_TOKEN")
PHONE_NUMBER_ID = os.getenv("PHONE_NUMBER_ID")
VERIFY_TOKEN = os.getenv("VERIFY_TOKEN", "phishshield123")

# Optional - only required for real AI image/video detection
HIVE_API_KEY = os.getenv("HIVE_API_KEY")

WHATSAPP_API_URL = (
    f"https://graph.facebook.com/v19.0/"
    f"{PHONE_NUMBER_ID}/messages"
)

HEADERS = {
    "Authorization": f"Bearer {WHATSAPP_TOKEN}",
    "Content-Type": "application/json"
}


# =========================================================
# LOAD KAGGLE TRAINED MODEL
# =========================================================

MODEL_PATH = "/home/ubuntu/phishshield/data/url_model.joblib"

VECTORIZER_PATH = (
    "/home/ubuntu/phishshield/data/url_vectorizer.joblib"
)

try:
    url_model = joblib.load(MODEL_PATH)
    url_vectorizer = joblib.load(VECTORIZER_PATH)

    print("Kaggle phishing URL model loaded successfully!")

except Exception as e:
    print("Could not load Kaggle model:", e)

    url_model = None
    url_vectorizer = None


# =========================================================
# URL EXTRACTION
# =========================================================

def extract_urls(text):

    if not text:
        return []

    pattern = r'https?://[^\s<>"\']+'

    urls = re.findall(pattern, text)

    # Remove punctuation commonly attached to URLs
    cleaned = []

    for url in urls:

        url = url.rstrip(".,);!?]}'\"")

        if url not in cleaned:
            cleaned.append(url)

    return cleaned


# =========================================================
# EXPAND SHORTENED URL
# =========================================================

def expand_url(url):

    try:

        response = requests.head(
            url,
            allow_redirects=True,
            timeout=5,
            headers={"User-Agent": "Mozilla/5.0"}
        )

        return response.url

    except Exception:

        return url


# =========================================================
# KAGGLE ML URL PREDICTION
# =========================================================

def predict_url_ml(url):

    if url_model is None or url_vectorizer is None:

        return None

    try:

        features = url_vectorizer.transform([url])

        prediction = int(
            url_model.predict(features)[0]
        )

        probabilities = (
            url_model.predict_proba(features)[0]
        )

        phishing_probability = float(
            probabilities[1]
        )

        return {
            "prediction":
                "phishing" if prediction == 1 else "safe",

            "score":
                phishing_probability
        }

    except Exception as e:

        print("ML prediction error:", e)

        return None


# =========================================================
# VIRUSTOTAL
# =========================================================

def scan_url_virustotal(url):

    if not VT_API_KEY:

        return None

    headers = {
        "x-apikey": VT_API_KEY
    }

    try:

        response = requests.post(
            "https://www.virustotal.com/api/v3/urls",
            headers=headers,
            data={"url": url},
            timeout=15
        )

        if response.status_code != 200:

            print(
                "VirusTotal submit error:",
                response.status_code,
                response.text
            )

            return None

        analysis_id = (
            response.json()["data"]["id"]
        )

        # Analysis can take a moment.
        # First try the analysis endpoint.
        result = requests.get(
            "https://www.virustotal.com/api/v3/"
            f"analyses/{analysis_id}",
            headers=headers,
            timeout=15
        )

        if result.status_code != 200:

            return None

        attributes = (
            result.json()
            .get("data", {})
            .get("attributes", {})
        )

        stats = attributes.get("stats")

        return stats

    except Exception as e:

        print("VirusTotal error:", e)

        return None


# =========================================================
# COMBINE ML + VIRUSTOTAL
# =========================================================

def analyze_url(url):

    expanded = expand_url(url)

    ml = predict_url_ml(expanded)

    vt = scan_url_virustotal(expanded)

    ml_score = 0.0
    vt_score = 0.0

    if ml:

        ml_score = ml["score"]

    if vt:

        malicious = vt.get("malicious", 0)
        suspicious = vt.get("suspicious", 0)

        total = sum(vt.values()) or 1

        vt_score = min(
            1.0,
            (
                malicious +
                (0.5 * suspicious)
            ) / total
        )

    # Kaggle model has higher weight because VT may
    # have no previous record for a new URL.
    if vt:

        final_score = (
            0.70 * ml_score +
            0.30 * vt_score
        )

    else:

        final_score = ml_score

    final_score = round(final_score, 3)

    if final_score >= 0.70:

        verdict = "HIGH RISK"

    elif final_score >= 0.45:

        verdict = "SUSPICIOUS"

    else:

        verdict = "LOW RISK"

    return {

        "original_url": url,

        "expanded_url": expanded,

        "ml": ml,

        "virustotal": vt,

        "risk_score": final_score,

        "verdict": verdict
    }


# =========================================================
# OCR
# =========================================================

def extract_text_from_image(image_bytes):

    try:

        image = Image.open(
            BytesIO(image_bytes)
        )

        image = image.convert("RGB")

        text = pytesseract.image_to_string(
            image
        )

        return text.strip()

    except Exception as e:

        print("OCR error:", e)

        return ""


# =========================================================
# QR CODE SCANNER
# =========================================================

def scan_qr_codes(image_bytes):

    results = []

    try:

        array = np.frombuffer(
            image_bytes,
            np.uint8
        )

        image = cv2.imdecode(
            array,
            cv2.IMREAD_COLOR
        )

        if image is None:

            return []

        detector = cv2.QRCodeDetector()

        # Try multiple QR codes first
        try:

            ok, decoded_info, points, _ = (
                detector.detectAndDecodeMulti(
                    image
                )
            )

            if ok:

                for value in decoded_info:

                    if value and value not in results:

                        results.append(value)

        except Exception:

            pass

        # Fallback to single QR
        if not results:

            value, points, _ = (
                detector.detectAndDecode(
                    image
                )
            )

            if value:

                results.append(value)

    except Exception as e:

        print("QR detection error:", e)

    return results


# =========================================================
# AI GENERATED MEDIA DETECTION
# =========================================================
def detect_ai_media(media_bytes, filename):
    """
    Detect AI-generated / deepfake images or videos
    using Hive V3 API.
    """

    if not HIVE_API_KEY:
        return {
            "available": False,
            "message": "Hive API key not configured"
        }

    try:
        import base64

        # Detect MIME type from filename
        lower_name = filename.lower()

        if lower_name.endswith(".mp4"):
            mime_type = "video/mp4"
        elif lower_name.endswith(".png"):
            mime_type = "image/png"
        elif lower_name.endswith(".webp"):
            mime_type = "image/webp"
        else:
            mime_type = "image/jpeg"

        encoded = base64.b64encode(media_bytes).decode("utf-8")

        media_base64 = (
            f"data:{mime_type};base64,{encoded}"
        )

        url = (
            "https://api.thehive.ai/api/v3/"
            "hive/ai-generated-and-deepfake-content-detection"
        )

        payload = {
            "media_metadata": True,
            "input": [
                {
                    "media_base64": media_base64
                }
            ]
        }

        headers = {
            "Authorization": f"Bearer {HIVE_API_KEY}",
            "Content-Type": "application/json"
        }

        response = requests.post(
            url,
            headers=headers,
            json=payload,
            timeout=60
        )

        print("Hive status:", response.status_code)

        if response.ok:
            hive_data = response.json()
            with open("hive_result.json", "w") as f:
                import json
                json.dump(hive_data, f, indent=2)
            print("Hive result saved to hive_result.json")

        if not response.ok:
            return {
                "available": False,
                "message": f"Hive API error {response.status_code}"
            }

        return {
            "available": True,
            "raw": response.json()
        }

    except Exception as e:
        print("Hive AI detection error:", e)

        return {
            "available": False,
            "message": str(e)
        }
# =========================================================
# WHATSAPP SEND MESSAGE
# =========================================================

def send_whatsapp_message(to, message):

    payload = {

        "messaging_product":
            "whatsapp",

        "to":
            to,

        "type":
            "text",

        "text": {
            "body": message
        }
    }

    try:

        response = requests.post(
            WHATSAPP_API_URL,
            headers=HEADERS,
            json=payload,
            timeout=20
        )

        print(
            "WhatsApp send:",
            response.status_code,
            response.text
        )

    except Exception as e:

        print(
            "WhatsApp send error:",
            e
        )


# =========================================================
# DOWNLOAD WHATSAPP MEDIA
# =========================================================

def download_media(media_id):

    try:

        auth_headers = {
            "Authorization":
                f"Bearer {WHATSAPP_TOKEN}"
        }

        metadata = requests.get(
            "https://graph.facebook.com/"
            f"v19.0/{media_id}",
            headers=auth_headers,
            timeout=15
        )

        metadata.raise_for_status()

        media_url = (
            metadata.json()
            .get("url")
        )

        if not media_url:

            return None

        media = requests.get(
            media_url,
            headers=auth_headers,
            timeout=60
        )

        media.raise_for_status()

        return media.content

    except Exception as e:

        print(
            "Media download error:",
            e
        )

        return None


# =========================================================
# FORMAT URL RESULT
# =========================================================

def format_url_result(result):

    url = result["expanded_url"]

    score = int(
        result["risk_score"] * 100
    )

    verdict = result["verdict"]

    if verdict == "HIGH RISK":

        icon = "🚨"

    elif verdict == "SUSPICIOUS":

        icon = "⚠️"

    else:

        icon = "✅"

    message = (
        f"{icon} *{verdict}*\n"
        f"🔗 {url[:100]}\n"
    )

    ml = result.get("ml")

    if ml:

        ml_percent = int(
            ml["score"] * 100
        )

        message += (
            f"🤖 Kaggle ML phishing probability: "
            f"{ml_percent}%\n"
        )

    vt = result.get(
        "virustotal"
    )

    if vt:

        malicious = vt.get(
            "malicious",
            0
        )

        suspicious = vt.get(
            "suspicious",
            0
        )

        message += (
            f"🛡️ VirusTotal: "
            f"{malicious} malicious, "
            f"{suspicious} suspicious\n"
        )

    else:

        message += (
            "🛡️ VirusTotal: "
            "No result available\n"
        )

    message += (
        f"🔒 Combined Risk Score: "
        f"{score}%"
    )

    return message


# =========================================================
# PROCESS TEXT
# =========================================================

def process_text_message(text):

    text = text.strip()

    if text.lower() in [
        "hi",
        "hello",
        "hey",
        "start"
    ]:

        return (
            "👋 Welcome to *PhishShield*!\n\n"
            "Send me suspicious content and I will "
            "analyse it.\n\n"
            "*Supported scans:*\n"
            "🔗 Phishing URLs\n"
            "🖼️ Screenshots / images\n"
            "🔳 QR codes\n"
            "🎥 Videos\n\n"
            "URL analysis uses our Kaggle-trained "
            "machine-learning model together with "
            "VirusTotal. 🛡️"
        )

    urls = extract_urls(text)

    if not urls:

        return (
            "📝 *PhishShield Message Analysis*\n\n"
            "No URL was detected in this message.\n\n"
            "Forward the suspicious message with its "
            "link, or send a screenshot so I can scan "
            "the visible text and QR codes."
        )

    reply = (
        "🛡️ *PhishShield URL Analysis*\n\n"
    )

    for url in urls[:3]:

        result = analyze_url(url)

        reply += (
            format_url_result(result)
            + "\n\n"
        )

    if any(
        analyze_url_result_is_risky(url)
        for url in urls[:3]
    ):

        reply += (
            "💡 *Safety advice:* Do not enter passwords, "
            "OTP codes, banking details or personal "
            "information on suspicious pages."
        )

    return reply.strip()


def analyze_url_result_is_risky(url):

    """
    Lightweight helper used only when required.
    """

    ml = predict_url_ml(
        expand_url(url)
    )

    if not ml:

        return False

    return ml["score"] >= 0.45


# =========================================================
# PROCESS IMAGE
# =========================================================

def process_image(image_bytes):

    reply = (
        "🖼️ *PhishShield Image Analysis*\n\n"
    )

    # ---------- QR ----------

    qr_values = scan_qr_codes(
        image_bytes
    )

    if qr_values:

        reply += (
            "🔳 *QR code detected*\n"
        )

        for qr in qr_values[:3]:

            reply += (
                f"Content: {qr[:150]}\n"
            )

            qr_urls = extract_urls(qr)

            # Some QR codes contain a URL without
            # additional text.
            if (
                not qr_urls and
                qr.startswith(
                    ("http://", "https://")
                )
            ):

                qr_urls = [qr]

            for url in qr_urls[:1]:

                result = analyze_url(url)

                reply += (
                    format_url_result(
                        result
                    )
                    + "\n"
                )

        reply += "\n"


    # ---------- OCR ----------

    text = extract_text_from_image(
        image_bytes
    )

    if text:


        urls = extract_urls(text)

        if urls:

            reply += (
                "🔗 *URL found in image*\n"
            )

            for url in urls[:2]:

                result = analyze_url(
                    url
                )

                reply += (
                    format_url_result(
                        result
                    )
                    + "\n\n"
                )

    else:

        reply += (
            "📝 OCR: No readable text detected\n\n"
        )

    # ---------- AI IMAGE ----------

    ai_result = detect_ai_media(
        image_bytes,
        "image.jpg"
    )

    if ai_result.get("available"):
        raw = ai_result.get("raw", {})
        ai_score = 0.0
        manipulation_score = 0.0

        def find_hive_scores(obj):
            nonlocal ai_score, manipulation_score
            if isinstance(obj, dict):
                if obj.get("class") == "ai_generated":
                    ai_score = max(ai_score, float(obj.get("value", 0)))
                elif obj.get("class") == "deepfake":
                    manipulation_score = max(manipulation_score, float(obj.get("value", 0)))
                for value in obj.values():
                    find_hive_scores(value)
            elif isinstance(obj, list):
                for item in obj:
                    find_hive_scores(item)

        find_hive_scores(raw)

        if ai_score >= 0.90:
            reply += "🤖 AI-Generated Image: Detected\n\n"
            reply += "⚠️ This image was likely created using AI.\n\n"
        else:
            reply += "🤖 AI-Generated Image: Not Detected\n\n"
            reply += "✅ No strong signs of AI generation were found.\n\n"

        if manipulation_score >= 0.90:
            reply += "🎭 AI Manipulation: Detected\n\n"
            reply += "⚠️ This image may have been changed using AI.\n"
        else:
            reply += "🎭 AI Manipulation: Not Detected\n\n"
            reply += "✅ No strong signs of AI manipulation were found.\n"

    else:
        reply += "🤖 AI image check is currently unavailable.\n"

    return reply.strip()


# =========================================================
# PROCESS VIDEO
# =========================================================

def process_video(video_bytes):

    reply = (
        "🎥 *PhishShield Video Analysis*\n\n"
    )

    # AI video/deepfake API
    ai_result = detect_ai_media(
        video_bytes,
        "video.mp4"
    )

    if ai_result.get("available"):
        raw = ai_result.get("raw", {})
        ai_score = 0.0
        manipulation_score = 0.0

        def find_video_scores(obj):
            nonlocal ai_score, manipulation_score
            if isinstance(obj, dict):
                if obj.get("class") == "ai_generated":
                    ai_score = max(ai_score, float(obj.get("value", 0)))
                elif obj.get("class") == "deepfake":
                    manipulation_score = max(manipulation_score, float(obj.get("value", 0)))
                for value in obj.values():
                    find_video_scores(value)
            elif isinstance(obj, list):
                for item in obj:
                    find_video_scores(item)

        find_video_scores(raw)

        if ai_score >= 0.90:
            reply += "🤖 AI-Generated Video: Detected\n\n"
            reply += "⚠️ This video was likely created using AI.\n\n"
        else:
            reply += "🤖 AI-Generated Video: Not Detected\n\n"
            reply += "✅ No strong signs of AI generation were found.\n\n"

        if manipulation_score >= 0.90:
            reply += "🎭 AI Manipulation: Detected\n\n"
            reply += "⚠️ This video may have been changed using AI.\n"
        else:
            reply += "🎭 AI Manipulation: Not Detected\n\n"
            reply += "✅ No strong signs of AI manipulation were found.\n"

    else:
        reply += "🤖 AI video check is currently unavailable.\n"

    # Extract a few frames for QR scanning.
    temp_path = None

    try:

        with tempfile.NamedTemporaryFile(
            suffix=".mp4",
            delete=False
        ) as temp:

            temp.write(video_bytes)

            temp_path = temp.name

        capture = cv2.VideoCapture(
            temp_path
        )

        total_frames = int(
            capture.get(
                cv2.CAP_PROP_FRAME_COUNT
            )
        )

        qr_found = []

        # Scan max 5 evenly distributed frames.
        if total_frames > 0:

            positions = np.linspace(
                0,
                total_frames - 1,
                num=min(
                    5,
                    total_frames
                ),
                dtype=int
            )

            for position in positions:

                capture.set(
                    cv2.CAP_PROP_POS_FRAMES,
                    int(position)
                )

                ok, frame = (
                    capture.read()
                )

                if not ok:

                    continue

                success, encoded = (
                    cv2.imencode(
                        ".jpg",
                        frame
                    )
                )

                if not success:

                    continue

                values = scan_qr_codes(
                    encoded.tobytes()
                )

                for value in values:

                    if value not in qr_found:

                        qr_found.append(
                            value
                        )

        capture.release()

        if qr_found:

            reply += (
                "\n🔳 *QR detected in video*\n"
            )

            for qr in qr_found[:3]:

                reply += (
                    f"{qr[:150]}\n"
                )

                if qr.startswith(
                    ("http://", "https://")
                ):

                    result = analyze_url(
                        qr
                    )

                    reply += (
                        format_url_result(
                            result
                        )
                        + "\n"
                    )


    except Exception as e:

        print(
            "Video processing error:",
            e
        )

        reply += (
            "\n⚠️ Could not analyse "
            "video frames."
        )

    finally:

        if (
            temp_path and
            os.path.exists(
                temp_path
            )
        ):

            try:

                os.remove(
                    temp_path
                )

            except Exception:

                pass

    return reply.strip()


def process_audio(audio_bytes):
    if not audio_bytes:
        return "❌ Could not analyse this audio."

    try:
        ai_result = detect_ai_media(
            audio_bytes,
            "audio.ogg"
        )

        if not ai_result.get("available"):
            return (
                "🎧 *PhishShield Audio Analysis*\n\n"
                "⚠️ AI voice detection could not be completed."
            )

        raw = ai_result.get("raw", {})
        outputs = raw.get("output", [])

        ai_scores = []

        for output in outputs:
            for item in output.get("classes", []):
                if item.get("class") == "ai_generated_audio":
                    ai_scores.append(
                        float(item.get("value", 0))
                    )

        if not ai_scores:
            return (
                "🎧 *PhishShield Audio Analysis*\n\n"
                "⚠️ AI voice result was inconclusive."
            )

        ai_score = max(ai_scores)
        ai_percent = ai_score * 100

        if ai_score >= 0.5:
            return (
                "🎧 *PhishShield Audio Analysis*\n\n"
                "🤖 *AI-Generated Voice: Detected*\n\n"
                "⚠️ This audio was likely generated or "
                "synthesized using AI.\n\n"
                f"📊 AI probability: {ai_percent:.2f}%"
            )

        return (
            "🎧 *PhishShield Audio Analysis*\n\n"
            "🤖 *AI-Generated Voice: Not Detected*\n\n"
            "✅ No strong signs of AI-generated speech "
            "were found.\n\n"
            f"📊 AI probability: {ai_percent:.2f}%"
        )

    except Exception as e:
        print("Hive audio error:", e)

        return (
            "🎧 *PhishShield Audio Analysis*\n\n"
            "⚠️ AI voice detection could not be completed."
        )


# =========================================================
# WEBHOOK VERIFICATION
# =========================================================

@app.route(
    "/webhook",
    methods=["GET"]
)
def verify_webhook():

    mode = request.args.get(
        "hub.mode"
    )

    token = request.args.get(
        "hub.verify_token"
    )

    challenge = request.args.get(
        "hub.challenge"
    )

    if (
        mode == "subscribe"
        and token == VERIFY_TOKEN
    ):

        print(
            "Webhook verified!"
        )

        return challenge, 200

    return "Forbidden", 403


# =========================================================
# RECEIVE WHATSAPP MESSAGE
# =========================================================

@app.route(
    "/webhook",
    methods=["POST"]
)
def receive_message():

    data = request.get_json()

    print(
        "Incoming:",
        data
    )

    try:

        value = (
            data["entry"][0]
            ["changes"][0]
            ["value"]
        )

        messages = value.get(
            "messages",
            []
        )

        if not messages:

            return jsonify({
                "status":
                    "no messages"
            }), 200

        msg = messages[0]

        from_number = msg[
            "from"
        ]

        message_type = msg[
            "type"
        ]

        # TEXT
        if message_type == "text":

            body = (
                msg["text"]["body"]
            )

            reply = (
                process_text_message(
                    body
                )
            )

        # IMAGE
        elif message_type == "image":

            media_id = (
                msg["image"]["id"]
            )

            image_bytes = (
                download_media(
                    media_id
                )
            )

            if image_bytes:

                reply = process_image(
                    image_bytes
                )

            else:

                reply = (
                    "❌ Could not download "
                    "the image."
                )

        # VIDEO
        elif message_type == "video":

            media_id = (
                msg["video"]["id"]
            )

            video_bytes = (
                download_media(
                    media_id
                )
            )

            if video_bytes:

                reply = process_video(
                    video_bytes
                )

            else:

                reply = (
                    "❌ Could not download "
                    "the video."
                )

        # AUDIO / VOICE NOTE
        elif message_type == "audio":
            media_id = msg["audio"]["id"]

            audio_bytes = download_media(
                media_id
            )

            if audio_bytes:
                reply = process_audio(
                    audio_bytes
                )
            else:
                reply = (
                    "❌ Could not download "
                    "the audio."
                )

        else:

            reply = (
                "❓ Supported formats:\n"
                "• Text / URLs\n"
                "• Images / screenshots\n"
                "• QR codes\n"
                "• Videos"
            )

        send_whatsapp_message(
            from_number,
            reply
        )

    except Exception as e:

        print(
            "Webhook error:",
            e
        )

    return jsonify({
        "status": "ok"
    }), 200


# =========================================================
# TEST URL ENDPOINT
# =========================================================

@app.route(
    "/check-url",
    methods=["POST"]
)
def check_url():

    data = (
        request.get_json()
        or {}
    )

    url = data.get(
        "url"
    )

    if not url:

        return jsonify({
            "error":
                "No URL provided"
        }), 400

    result = analyze_url(
        url
    )

    return jsonify(
        result
    )


# =========================================================
# HEALTH CHECK
# =========================================================

@app.route(
    "/health",
    methods=["GET"]
)
def health():

    return jsonify({

        "status":
            "running",

        "kaggle_model":
            url_model is not None,

        "virustotal":
            bool(VT_API_KEY),

        "whatsapp":
            bool(
                WHATSAPP_TOKEN
                and
                PHONE_NUMBER_ID
            ),

        "ai_media_detector":
            bool(
                HIVE_API_KEY
            )
    })


# TWILIO WHATSAPP ADAPTER - PHISHSHIELD
# Existing Meta webhook and detection functions unchanged
# =========================================================

from flask import Response


def download_twilio_media(media_url):
    """Download incoming media securely using Twilio credentials."""

    account_sid = os.getenv("TWILIO_ACCOUNT_SID")
    auth_token = os.getenv("TWILIO_AUTH_TOKEN")

    if not account_sid or not auth_token:
        print("Twilio credentials missing from environment")
        return None

    try:
        response = requests.get(
            media_url,
            auth=(account_sid, auth_token),
            timeout=30
        )

        response.raise_for_status()
        return response.content

    except Exception as e:
        print("Twilio media download error:", e)
        return None




def send_twilio_audio(to, audio_url):
    """Send PhishShield's generated voice reply as WhatsApp audio."""

    account_sid = os.getenv("TWILIO_ACCOUNT_SID")
    auth_token = os.getenv("TWILIO_AUTH_TOKEN")

    if not account_sid or not auth_token:
        print("Twilio credentials missing")
        return

    api_url = (
        f"https://api.twilio.com/2010-04-01/"
        f"Accounts/{account_sid}/Messages.json"
    )

    payload = {
        "From": "whatsapp:+14155238886",
        "To": to,
        "MediaUrl": audio_url
    }

    try:
        response = requests.post(
            api_url,
            data=payload,
            auth=(account_sid, auth_token),
            timeout=30
        )

        print("Twilio audio send:", response.status_code, response.text)
        response.raise_for_status()

    except Exception as e:
        print("Twilio audio send error:", e)


def send_twilio_message(to, message):
    """Send PhishShield's analysis back to the WhatsApp user."""

    account_sid = os.getenv("TWILIO_ACCOUNT_SID")
    auth_token = os.getenv("TWILIO_AUTH_TOKEN")

    if not account_sid or not auth_token:
        print("Twilio credentials missing")
        return

    api_url = (
        f"https://api.twilio.com/2010-04-01/"
        f"Accounts/{account_sid}/Messages.json"
    )

    payload = {
        "From": "whatsapp:+14155238886",
        "To": to,
        "Body": message
    }

    try:
        response = requests.post(
            api_url,
            data=payload,
            auth=(account_sid, auth_token),
            timeout=30
        )

        print("Twilio send:", response.status_code, response.text)
        response.raise_for_status()

    except Exception as e:
        print("Twilio send error:", e)


LAST_TWILIO_CONTENT = {}
LAST_TWILIO_PENDING = {}

def send_voice_answer(incoming_number, question, context, language):
    import os, secrets, shutil
    from voice_reply import generate_spoken_reply, convert_to_whatsapp_audio
    answer, wav_path = generate_spoken_reply(
        question, context=context, language=language
    )
    ogg_path = convert_to_whatsapp_audio(wav_path)
    audio_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'voice_out')
    os.makedirs(audio_dir, exist_ok=True)
    filename = secrets.token_hex(16) + '.ogg'
    final_audio_path = os.path.join(audio_dir, filename)
    shutil.move(ogg_path, final_audio_path)
    if os.path.exists(wav_path): os.remove(wav_path)
    audio_url = 'https://phishshieldbot.duckdns.org/voice-reply/' + filename
    send_twilio_message(incoming_number, 'PhishShield: ' + answer)
    send_twilio_audio(incoming_number, audio_url)

@app.route("/twilio-webhook", methods=["POST"])
def twilio_receive_message():

    try:
        incoming_number = request.form.get("From", "")
        body = request.form.get("Body", "").strip()
        media_count = int(request.form.get("NumMedia", "0"))

        print(
            "Twilio incoming:",
            incoming_number,
            "Media count:",
            media_count
        )

        reply = ""

        # TEXT / URL
        if media_count == 0:
            pending = LAST_TWILIO_PENDING.get(incoming_number)

            if pending:
                choices = {
                    "1": "English",
                    "2": "Tamil",
                    "3": "Hindi",
                    "4": "Malayalam"
                }

                choice = body.strip()

                if choice in choices:
                    LAST_TWILIO_PENDING.pop(incoming_number, None)
                    send_voice_answer(
                        incoming_number,
                        pending["question"],
                        pending["context"],
                        choices[choice]
                    )
                    reply = ""
                else:
                    reply = "Please choose 1 English, 2 Tamil, 3 Hindi, or 4 Malayalam."

            else:
                reply = process_text_message(body)

                if body and incoming_number:
                    LAST_TWILIO_CONTENT[incoming_number] = {
                        "content": body,
                        "result": reply
                    }
                    print("Saved latest message context for", incoming_number)

        else:
            media_url = request.form.get("MediaUrl0")
            content_type = request.form.get(
                "MediaContentType0", ""
            ).lower()

            media_bytes = download_twilio_media(media_url)

            if not media_bytes:
                reply = "❌ Could not download the media. Please try again."

            # IMAGE / SCREENSHOT / QR
            elif content_type.startswith("image/"):
                reply = process_image(media_bytes)

            # VIDEO
            elif content_type.startswith("video/"):
                reply = process_video(media_bytes)

            # AUDIO / VOICE NOTE - LIVE AI ASSISTANT
            elif content_type.startswith("audio/"):
                try:
                    import os
                    import secrets
                    import shutil

                    from voice_transcriber import transcribe_audio
                    from voice_reply import (
                        generate_spoken_reply,
                        convert_to_whatsapp_audio
                    )

                    extension = ".ogg"

                    if "mpeg" in content_type or "mp3" in content_type:
                        extension = ".mp3"
                    elif "wav" in content_type:
                        extension = ".wav"
                    elif "mp4" in content_type:
                        extension = ".mp4"

                    print("Transcribing incoming voice note...")

                    transcript = transcribe_audio(
                        media_bytes, extension
                    )

                    if not transcript:
                        reply = (
                            "Sorry, I couldn't understand your voice note. "
                            "Please try speaking clearly and sending it again."
                        )
                    else:
                        print("Voice transcript:", transcript)

                        saved_context = LAST_TWILIO_CONTENT.get(incoming_number)
                        context = None

                        if saved_context:
                            context = (
                                "Forwarded message or link: "
                                + saved_context["content"]
                                + "\\nPhishShield detection result: "
                                + saved_context["result"]
                            )

                        LAST_TWILIO_PENDING[incoming_number] = {
                            "question": transcript,
                            "context": context
                        }

                        reply = (
                            "🌐 *Choose your response language*\n\n"
                            "1️⃣ English\n"
                            "2️⃣ Tamil\n"
                            "3️⃣ Hindi\n"
                            "4️⃣ Malayalam\n\n"
                            "Reply with 1, 2, 3, or 4."
                        )

                except Exception as e:
                    print("Voice assistant error:", str(e))
                    reply = (
                        "Sorry, my voice assistant is temporarily unavailable. "
                        "Please try again shortly."
                    )

            else:
                reply = (
                    "❓ PhishShield supports text, URLs, "
                    "images, QR codes, videos and audio."
                )

        if reply.strip():
            send_twilio_message(incoming_number, reply)

    except Exception as e:
        print("Twilio webhook error:", e)

    return Response("OK", status=200)

# =========================================================
# START
# =========================================================



@app.route("/voice-reply/<filename>", methods=["GET"])
def serve_voice_reply(filename):
    import re
    from flask import send_file

    if not re.fullmatch(r"[a-f0-9]{32}\.ogg", filename):
        return Response("Not found", status=404)

    audio_dir = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "voice_out"
    )

    audio_path = os.path.join(audio_dir, filename)

    if not os.path.isfile(audio_path):
        return Response("Not found", status=404)

    return send_file(
        audio_path,
        mimetype="audio/ogg",
        as_attachment=False,
        conditional=True
    )


if __name__ == "__main__":

    print(
        "PhishShield bot starting..."
    )

    print(
        "Kaggle ML:",
        "READY"
        if url_model
        else "NOT READY"
    )

    print(
        "VirusTotal:",
        "READY"
        if VT_API_KEY
        else "NOT READY"
    )

    print(
        "AI Media Detection:",
        "READY"
        if HIVE_API_KEY
        else "NOT CONFIGURED"
    )

    app.run(
        debug=False,
        host="0.0.0.0",
        port=5000
    )