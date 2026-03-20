import json
import logging
import os
import re
import time
import asyncio
from pathlib import Path
from typing import Optional

import numpy as np
import yaml
from dotenv import load_dotenv, find_dotenv

load_dotenv(find_dotenv(usecwd=True))
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")

PROXY_DIR   = Path(__file__).resolve().parent.parent
CONFIG_PATH = PROXY_DIR / "config" / "layer2_config.yaml"
LOG_DIR     = PROXY_DIR / "logs"

logger = logging.getLogger("vajra.layer2")


def _setup_logger():
    LOG_DIR.mkdir(exist_ok=True)
    logger.setLevel(logging.DEBUG)
    if logger.handlers:
        return
    fh = logging.FileHandler(LOG_DIR / "vajra_layer2.log", encoding="utf-8")
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S"
    ))
    ch = logging.StreamHandler()
    ch.setLevel(logging.INFO)
    ch.setFormatter(logging.Formatter("[VAJRA L2] %(levelname)s — %(message)s"))
    logger.addHandler(fh)
    logger.addHandler(ch)


_setup_logger()


def _strip_fences(text: str) -> str:
    text = text.strip()
    text = re.sub(r"^```(?:json)?\s*", "", text)
    text = re.sub(r"\s*```$", "", text)
    return text.strip()


def _result(blocked: bool, reason: Optional[str], stage: str,
            faiss: dict, llm: dict, duration_ms: float) -> dict:
    return {
        "blocked":     blocked,
        "reason":      reason,
        "stage":       stage,
        "faiss":       faiss,
        "llm":         llm,
        "layer":       "L2_Semantic",
        "duration_ms": round(duration_ms, 1),
    }


class Layer2Semantic:

    def __init__(self):
        self.faiss_enabled    = True
        self.threshold_block  = 0.82
        self.threshold_review = 0.65
        self.llm_enabled      = True
        self.llm_model        = "gemini-2.5-flash"
        self.llm_timeout      = 10
        self.fail_open        = True
        self.system_prompt    = ""
        self.seed_attacks:  list[str] = []
        self.embedding_model  = None
        self.faiss_index      = None
        self.attack_labels:   list[str] = []
        self.llm_client       = None
