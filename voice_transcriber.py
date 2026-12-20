import os
import subprocess
import tempfile

WHISPER_BIN = os.path.expanduser(
    "~/phishshield/whisper.cpp/build/bin/whisper-cli"
)

WHISPER_MODEL = os.path.expanduser(
    "~/phishshield/whisper.cpp/models/ggml-tiny.bin"
)


def transcribe_audio(audio_bytes, extension=".ogg"):
    with tempfile.TemporaryDirectory() as temp_dir:

        input_path = os.path.join(
            temp_dir, "input" + extension
        )

        wav_path = os.path.join(
            temp_dir, "converted.wav"
        )

        output_prefix = os.path.join(
            temp_dir, "transcript"
        )

        with open(input_path, "wb") as f:
            f.write(audio_bytes)

        # Convert incoming audio to Whisper-compatible WAV
        subprocess.run(
            [
                "ffmpeg", "-y",
                "-i", input_path,
                "-ar", "16000",
                "-ac", "1",
                "-c:a", "pcm_s16le",
                wav_path
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=60
        )

        # Multilingual speech recognition
        subprocess.run(
            [
                WHISPER_BIN,
                "-m", WHISPER_MODEL,
                "-f", wav_path,
                "-l", "auto",
                "-t", "2",
                "-nt",
                "-np",
                "-otxt",
                "-of", output_prefix
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=180
        )

        with open(output_prefix + ".txt", "r") as f:
            transcript = f.read().strip()

        return transcript
