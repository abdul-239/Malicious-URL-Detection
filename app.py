from pyexpat import features

from flask import Flask, render_template, request, redirect, session
import pickle
import re
import sqlite3
from urllib.parse import urlparse

def extract_features(url):
    parsed = urlparse(url)

    domain = parsed.netloc
    path = parsed.path
    params = parsed.query

    features = []

    # URL
    features.append(url.count('.'))
    features.append(url.count('-'))
    features.append(url.count('/'))
    features.append(url.count('?'))
    features.append(url.count('='))
    features.append(url.count('@'))
    features.append(url.count('&'))
    features.append(url.count('%'))
    features.append(len(url))

    # Domain
    features.append(domain.count('.'))
    features.append(domain.count('-'))
    features.append(sum(1 for c in domain if c in "aeiou"))
    features.append(len(domain))
    features.append(1 if re.search(r'\d+\.\d+\.\d+\.\d+', domain) else 0)

    # Path / Params
    features.append(len(path))
    features.append(len(path.split('/')[-1]))
    features.append(len(params))
    features.append(params.count('&') + 1 if params else 0)

    # Shortened URL
    features.append(1 if any(x in url for x in ["bit.ly", "tinyurl", "goo.gl"]) else 0)

    return features

app = Flask(__name__)
app.secret_key = "your_secret_key"

# Load model
vector = pickle.load(open("vectorizer.pkl", 'rb'))
model = pickle.load(open("phishing.pkl", 'rb'))

model2 = pickle.load(open("phishing2.pkl", 'rb'))
scaler = pickle.load(open("scaler.pkl", "rb"))
# Create DB (if not exists)
def init_db():
    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS links (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT,
            result TEXT
        )
    """)
    conn.commit()
    conn.close()

init_db()

@app.route("/home")
def home():
    if "user" not in session:
        return redirect("/login")
    return render_template("home.html")

@app.route("/")
def main():
    return redirect("/home")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        # Simple hardcoded login (can upgrade later)
        if username == "admin" and password == "1234":
            session["user"] = username
            return redirect("/")
        else:
            return render_template("login.html", error="Invalid Credentials")

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect("/login")


@app.route("/main", methods=['GET', 'POST'])
def index():

    # 🔐 Check login
    if "user" not in session:
        return redirect("/login")

    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()

    if request.method == "POST":
        url = request.form['url']

        # cleaned_url = re.sub(r'^https?://(www\.)?', '', url)

        # prediction = model.predict(vector.transform([cleaned_url]))[0]
        # features = extract_features(url)
        # print(features)
        # predict2 = model2.predict([features])[0]
        features = extract_features(url)
        features = scaler.transform([features])

        predict2 = model2.predict(features)[0]
        # if prediction == 'bad':
        #     result = "Phishing"
        # elif prediction == 'good':
        #     result = "Safe"
        # else:
        #     result = "Error"
        if predict2 == 0:
            result = "Safe"
        else:
            result = "Phishing"

        cursor.execute("INSERT INTO links (url, result) VALUES (?, ?)", (url, result))
        conn.commit()

    cursor.execute("SELECT url, result FROM links ORDER BY id DESC")
    links = cursor.fetchall()

    conn.close()

    return render_template("index.html", links=links)

@app.route("/dashboard")
def dashboard():

    if "user" not in session:
        return redirect("/login")

    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM links")
    total = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM links WHERE result='Phishing'")
    phishing = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM links WHERE result='Safe'")
    safe = cursor.fetchone()[0]

    conn.close()

    if total == 0:
        threat_percent = 0
    else:
        threat_percent = int((phishing / total) * 100)

    if threat_percent < 30:
        level = "Low"
    elif threat_percent < 70:
        level = "Medium"
    else:
        level = "High"

    return render_template("dashboard.html",
                           total=total,
                           phishing=phishing,
                           safe=safe,
                           threat_percent=threat_percent,
                           level=level)


@app.route("/help")
def help_page():
    if "user" not in session:
        return redirect("/login")
    return render_template("help.html")


if __name__ == "__main__":
    app.run(debug=True)