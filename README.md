# Sentinel — AI Spam & Phishing Detection

A local-first message security dashboard. It combines TF-IDF text features, Multinomial Naive Bayes, Logistic Regression, and transparent URL/social-engineering checks. Scan history is stored in a local SQLite database.

## Run on Windows

Open a VS Code terminal in this project's `backend` folder. This setup uses Python 3.13 installed with the standard Windows per-user installer:

```powershell
& "$env:LOCALAPPDATA\Programs\Python\Python313\python.exe" -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app:app --reload --host 127.0.0.1 --port 8000
```

If Python 3.13 is installed in a different location, use that `python.exe` path to create `.venv`. Leave the backend terminal running and open **http://127.0.0.1:8000** in your browser. The backend serves the dashboard and API, so no second server is needed.

The model trains from `backend/data/spam.csv` when the server starts. The included SMS spam dataset helps identify spam-like text, but cannot verify sender identity, inspect a website's live reputation, or guarantee safety. Scanned text is stored in `backend/data/scans.db` on this device. Do not paste passwords, one-time codes, or confidential messages. A low score is not proof that a message is safe.

## Features

- Scan email/SMS text and review a risk score with explainable signals.
- Inspect suspicious URL patterns and common credential/urgency language.
- Compare Naive Bayes and Logistic Regression scores.
- Browse and clear local scan history; view summary analytics.
- Review model limitations; edit your display name.

## API

- `GET /api/health`
- `POST /api/scan` with `{ "text": "..." }`
- `GET /api/history`
- `GET /api/stats`
- `DELETE /api/history`
## Deploy on Render

The repository includes a Render Blueprint file for a free Python web service. Connect the repository as a Render Blueprint. The service builds from the repository root and serves the UI and API from the same domain.

For the public demo, SAVE_SCAN_HISTORY=false prevents the app from storing visitors' message text in shared scan history. Scan totals and history are therefore not retained. Do not paste passwords, one-time codes, or confidential messages.

The free service may sleep while idle. Its filesystem and SQLite data are temporary; the included training CSV is part of the repository.
