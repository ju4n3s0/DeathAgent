import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
OUT_DIR = os.getenv("BEHAVIORAL_OUT_DIR", os.path.join(DATA_DIR, "out"))
