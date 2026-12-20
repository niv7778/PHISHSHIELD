import os
import asyncio
import subprocess
import tempfile
from voice_assistant import generate_voice_assistant_reply

VOICE_MAP = {
    "English": "en-IN-NeerjaNeural",
    "Tamil": "ta-IN-PallaviNeural",
    "Hindi": "hi-IN-SwaraNeural",
    "Malayalam": "ml-IN-SobhanaNeural"
}


def generate_edge_audio(text, language, output_path):
    import edge_tts

    voice = VOICE_MAP.get(language, VOICE_MAP["English"])

    async def create_audio():
        communicate = edge_tts.Communicate(
            text,
            voice,
            rate="-5%",
            pitch="+0Hz"
        )
        await communicate.save(output_path)

    asyncio.run(create_audio())


def generate_spoken_reply(question, context=None, language="English"):
    answer = generate_voice_assistant_reply(
        question,
        context=context,
        language=language
    )

    with tempfile.NamedTemporaryFile(suffix=".mp3", delete=False) as audio_file:
        audio_path = audio_file.name

    try:
        generate_edge_audio(answer, language, audio_path)
        return answer, audio_path

    except Exception:
        if os.path.exists(audio_path):
            os.remove(audio_path)
        raise


def convert_to_whatsapp_audio(audio_path):
    output_path = tempfile.mktemp(suffix=".ogg")

    subprocess.run(
        [
            "ffmpeg", "-y",
            "-i", audio_path,
            "-c:a", "libopus",
            "-b:a", "32k",
            "-vbr", "on",
            "-application", "voip",
            output_path
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        timeout=120
    )

    return output_path


if __name__ == "__main__":
    question = input("Ask PhishShield: ")
    language = input("Language (English/Tamil/Hindi/Malayalam): ")

    answer, audio_path = generate_spoken_reply(
        question,
        language=language
    )

    print("\nPhishShield says:")
    print(answer)
    print("\nGenerated audio:", audio_path)
    print("Audio size:", os.path.getsize(audio_path), "bytes")
