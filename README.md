# 🛡️ ScamShield – Don't Just Trust. Verify.

## About the Project

ScamShield is a simple web-based scam detection website made as part of our college Web Technology project.

The idea behind this project was to create a platform where users can paste suspicious messages or links and get a basic idea of whether they might be related to a scam.

It uses predefined keywords, phrases and rules to analyze the input and generate a risk score.

## Features

- Simple and user-friendly interface.
- Scan suspicious messages and URLs.
- Detect predefined scam-related keywords and patterns.
- Basic URL checks for suspicious links.
- Generate a risk score from 0 to 100.
- Classify results into Low, Medium and High Risk.
- Display detected warning signs and analysis details.

## Technologies Used

- **HTML** – Website structure.
- **CSS** – Styling and layout.
- **JavaScript** – Frontend functionality.
- **PHP** – Backend processing and analysis.
- **XML** – Stores predefined scam detection rules.
- **XAMPP** – Local server environment.

## How Does It Work?

ScamShield follows a basic rule-based detection approach.

1. The user enters a suspicious message or URL in the scanner.
2. JavaScript sends the input to the PHP backend.
3. PHP processes the input and checks it against predefined rules stored in `scam_rules.xml`.
4. The system looks for suspicious keywords, phrases and certain URL characteristics.
5. Based on the matched rules and their assigned weights, a risk score is calculated.
6. The result is displayed with a risk level and detected warning signs.

### Risk Classification

| Score | Result |
|---|---|
| 0–29 | Low Risk |
| 30–59 | Medium Risk |
| 60–100 | High Risk |

## Project Structure

```text
ScamShield/
│
├── index.html
├── about.html
├── how.html
├── scanner.html
│
├── style.css
├── script.js
│
├── scan.php
├── analyzer.php
├── scam_rules.xml
│
├── logo.png
└── README.md
```

## How to Run the Project (Using XAMPP)

Since our project uses PHP, it needs a local server to run properly.

**Step 1:** Download and install XAMPP from https://www.apachefriends.org/

**Step 2:** Open the XAMPP Control Panel and start Apache.

**Step 3:** Locate the `htdocs` folder inside your XAMPP installation directory.

On Windows, its default location is:

```text
C:\xampp\htdocs
```

**Step 4:** Download or clone this repository and extract the project folder.

**Step 5:** Copy the complete ScamShield folder into `htdocs`.

Your path should look like:

```text
C:\xampp\htdocs\ScamShield
```

**Step 6:** Open your browser and visit:

```text
http://localhost/ScamShield/
```

The homepage should now open.

You can navigate to the scanner and test it by entering a sample message or URL.

**Note:** Make sure the PHP SimpleXML extension is enabled in XAMPP, as it is required to read the XML rules file. If you change its settings in `php.ini`, restart Apache.

## Limitations

ScamShield is a small college project developed within limited time and resources. It is not a fully developed or professional scam detection system.

Some of its limitations are:

- It only detects patterns included in our predefined rules.
- It does not use AI or machine learning.
- New or differently worded scams may go undetected.
- Some genuine messages may also be marked as suspicious.
- URL checking is basic and does not verify a website's actual reputation.
- It does not use any live scam or threat database.

The results are only meant for basic awareness and demonstration. A Low Risk result does not guarantee that a message or link is safe.

## Future Improvements

If developed further, we would like to:

- Add more scam detection rules.
- Improve URL checking.
- Support multiple languages.
- Connect to live threat databases.
- Explore AI/ML-based detection.
- Improve overall detection accuracy.

## Our Experience

Building ScamShield gave us an opportunity to understand how HTML, CSS and JavaScript can work together with a PHP backend.

It also helped us learn about form handling, backend processing, XML files and basic rule-based analysis.

This project was mainly developed for learning purposes, and there is still plenty of scope for improvement.

---

**ScamShield – Don't Just Trust. Verify.**
