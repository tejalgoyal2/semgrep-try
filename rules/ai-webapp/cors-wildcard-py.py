from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from flask import Flask
from flask_cors import CORS

api = FastAPI()
# ruleid: cors-wildcard-py
api.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)
# ok: cors-wildcard-py
api.add_middleware(CORSMiddleware, allow_origins=["https://lockin.example.com"])

app = Flask(__name__)
# ruleid: cors-wildcard-py
CORS(app)
# ok: cors-wildcard-py
CORS(app, origins=["https://lockin.example.com"])
