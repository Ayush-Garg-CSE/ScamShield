<?php

function normalizeText($text) {
    $text = html_entity_decode((string)$text, ENT_QUOTES | ENT_HTML5, "UTF-8");
    $text = strtolower($text);

    // Normalize common banking abbreviations before punctuation is removed.
    $text = preg_replace('/\ba\s*\/\s*c\b/i', ' account ', $text);
    $text = preg_replace('/\ba\s+c\b/i', ' account ', $text);
    $text = preg_replace('/\bacct\b/i', 'account', $text);
    $text = preg_replace('/\bemi\b/i', 'emi', $text);

    $replacements = array(
        "p0wer" => "power",
        "b!ii" => "bill",
        "b!ll" => "bill",
        "b1ll" => "bill",
        "disc0nnect" => "disconnect",
        "cust0mer" => "customer",
        "ver1fy" => "verify",
        "kyc upd@te" => "kyc update",
        "acc0unt" => "account"
    );

    $text = str_replace(
        array_keys($replacements),
        array_values($replacements),
        $text
    );

    $text = preg_replace('/(?<=[a-z])0(?=[a-z])/i', 'o', $text);
    $text = preg_replace('/(?<=[a-z])1(?=[a-z])/i', 'i', $text);
    $text = preg_replace('/(?<=[a-z])!(?=[a-z])/i', 'i', $text);

    $text = preg_replace('/[^\p{L}\p{N}\s]/u', ' ', $text);
    $text = preg_replace('/\s+/u', ' ', $text);

    return trim($text);
}


function isAwarenessSentence($sentence) {
    $patterns = array(
        '/\bnever share\b/i',
        '/\bdo not share\b/i',
        '/\bdont share\b/i',
        '/\bavoid sharing\b/i',
        '/\bnever provide\b/i',
        '/\bdo not provide\b/i',
        '/\bscammers may ask\b/i',
        '/\bfraudsters may ask\b/i',
        '/\bhow to identify a scam\b/i',
        '/\bthis is an example of a scam\b/i',
        '/\bawareness message\b/i',
        '/\bplease stay alert\b/i',
        '/\bdo not click suspicious links\b/i'
    );

    foreach ($patterns as $pattern) {
        if (preg_match($pattern, $sentence)) {
            return true;
        }
    }

    return false;
}


function phraseMatches($text, $phrase) {
    $phrase = normalizeText($phrase);
    if ($phrase === "") return false;

    // Preserve every meaningful word in the rule. Only permit a few common
    // grammatical words between them; never reduce a rule to a generic word
    // such as "today", "account", or "profit".
    $words = preg_split('/\s+/u', $phrase);
    $stopWords = array(
        "a", "an", "the", "your", "our", "their", "his", "her", "its",
        "is", "are", "was", "were", "be", "been", "being", "to", "for",
        "of", "in", "on", "at", "by", "with", "from", "and", "or",
        "this", "that", "you", "we", "us", "will", "would", "can",
        "could", "has", "have", "had", "do", "does", "did"
    );
    $filler = '(?:\\s+(?:' . implode('|', array_map(function($w) { return preg_quote($w, '/'); }, $stopWords)) . ')){0,3}';
    $parts = array();
    foreach ($words as $word) {
        $parts[] = preg_quote($word, '/');
    }
    $regex = '/(?<![\\p{L}\\p{N}])' . implode($filler . '\\s+', $parts) . '(?![\\p{L}\\p{N}])/iu';
    return preg_match($regex, $text) === 1;
}


function analyzeMessage($message) {
    $xmlFile = __DIR__ . "/scam_rules.xml";

    if (!file_exists($xmlFile)) {
        throw new Exception("scam_rules.xml was not found.");
    }

    if (!function_exists('simplexml_load_file')) {
        throw new Exception("PHP SimpleXML extension is not enabled. Enable it in php.ini and restart Apache.");
    }

    libxml_use_internal_errors(true);
    $xml = simplexml_load_file($xmlFile);

    if ($xml === false) {
        throw new Exception("Could not read scam_rules.xml. Check its XML formatting.");
    }

    $sentences = preg_split('/(?<=[.!?])\s+|\n+/u', $message);

    $categoryMatches = array();
    $categoryNames = array();
    $categoryWeights = array();

    foreach ($sentences as $sentence) {
        $text = normalizeText($sentence);

        if ($text === "" || isAwarenessSentence($text)) {
            continue;
        }

        foreach ($xml->category as $category) {
            $id = (string)$category["id"];
            $name = (string)$category["name"];
            $weight = (int)$category["weight"];

            foreach ($category->pattern as $pattern) {
                $originalPattern = trim((string)$pattern);

                if (
                    $originalPattern !== "" &&
                    phraseMatches($text, $originalPattern)
                ) {
                    if (!isset($categoryMatches[$id])) {
                        $categoryMatches[$id] = array();
                        $categoryNames[$id] = $name;
                        $categoryWeights[$id] = $weight;
                    }

                    $categoryMatches[$id][] = $originalPattern;
                }
            }
        }
    }

    $score = 0;
    $findings = array();

    foreach ($categoryMatches as $id => $matches) {
        $matches = array_values(array_unique($matches));

        $score += $categoryWeights[$id];

        $findings[] = array(
            "category" => $categoryNames[$id],
            "weight" => $categoryWeights[$id],
            "matches" => array_slice($matches, 0, 5)
        );
    }

    return array(
        "score" => $score,
        "findings" => $findings,
        "categories" => array_keys($categoryMatches)
    );
}


function analyzeURLs($message) {
    $pattern = '/(?:https?:\/\/|www\.)[^\s<>"\']+|(?<![@\w])(?:[a-z0-9-]+\.)+(?:com|net|org|in|co|info|biz|online|site|xyz|top|live|store|app|io)(?:\/[^\s<>"\']*)?/i';

    preg_match_all($pattern, $message, $matches);

    $urls = array();

    foreach ($matches[0] as $url) {
        $url = rtrim($url, ".,!?;:)]}\"'");

        if ($url !== "") {
            $urls[] = $url;
        }
    }

    $urls = array_values(array_unique($urls));
    $warnings = array();

    $shorteners = array(
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "cutt.ly",
        "is.gd",
        "rb.gy",
        "shorturl.at",
        "rebrand.ly",
        "ow.ly"
    );

    foreach ($urls as $url) {
        $parseUrl = $url;

        if (stripos($parseUrl, "www.") === 0) {
            $parseUrl = "https://" . $parseUrl;
        }

        if (!preg_match('/^https?:\/\//i', $parseUrl)) {
            $parseUrl = "https://" . $parseUrl;
        }

        $host = parse_url($parseUrl, PHP_URL_HOST);

        if (!$host) {
            $warnings[] = "A link could not be interpreted.";
            continue;
        }

        $host = strtolower($host);

        if (in_array($host, $shorteners, true)) {
            $warnings[] = "A shortened URL was detected.";
        }

        if (filter_var($host, FILTER_VALIDATE_IP)) {
            $warnings[] = "A link uses an IP address instead of a domain.";
        }

        if (strpos($host, "xn--") !== false) {
            $warnings[] = "A domain contains encoded characters.";
        }

        if (substr_count($host, ".") >= 4) {
            $warnings[] = "A link has an unusually complex subdomain.";
        }

        if (preg_match('/^http:\/\//i', $url)) {
            $warnings[] = "A link does not use HTTPS.";
        }
    }

    return array(
        "count" => count($urls),
        "warnings" => array_values(array_unique($warnings))
    );
}


function calculateCombinationBonuses($categories, &$details) {
    $has = function($id) use ($categories) {
        return in_array($id, $categories, true);
    };

    $bonus = 0;

    $rules = array(
        array(
            array("utility_threat", "unpaid_bill", "urgency"),
            15,
            "Utility disconnection combined with unpaid-bill pressure and urgency (+15)"
        ),
        array(
            array("account_threat", "urgency"),
            8,
            "Account threat combined with urgency (+8)"
        ),
        array(
            array("credential_request", "impersonation"),
            12,
            "Credential request combined with impersonation (+12)"
        ),
        array(
            array("fake_reward", "payment_demand"),
            12,
            "Fake reward combined with a payment demand (+12)"
        ),
        array(
            array("job_scam", "payment_demand"),
            12,
            "Job offer combined with an advance-payment demand (+12)"
        ),
        array(
            array("remote_access", "account_threat"),
            12,
            "Remote access combined with an account threat (+12)"
        ),
        array(
            array("remote_access", "credential_request"),
            12,
            "Remote access combined with credential risk (+12)"
        ),
        array(
            array("link_instruction", "account_threat"),
            12,
            "Suspicious link combined with an account threat (+12)"
        ),
        array(
            array("upi_scam", "payment_demand"),
            10,
            "UPI manipulation combined with a payment demand (+10)"
        ),
        array(
            array("digital_arrest", "secrecy"),
            12,
            "Digital-arrest threat combined with secrecy pressure (+12)"
        ),
        array(
            array("digital_arrest", "payment_demand"),
            15,
            "Digital-arrest threat combined with a money demand (+15)"
        ),
        array(
            array("delivery_scam", "payment_demand"),
            10,
            "Delivery or customs claim combined with a payment demand (+10)"
        ),
        array(
            array("impersonation", "payment_demand"),
            10,
            "Authority impersonation combined with a payment demand (+10)"
        ),
        array(
            array("loan_repayment_context", "scheduled_bank_debit", "advance_account_funding"),
            5,
            "Loan repayment, scheduled debit and advance-funding instruction appear together (+5); verify through the bank's official channel"
        ),
        array(
            array("account_threat", "kyc_phishing", "link_instruction"),
            15,
            "Account-blocking threat combined with KYC pressure and a verification link (+15)"
        ),
        array(
            array("investment_scam", "guaranteed_return_claim", "rapid_profit_claim"),
            15,
            "Investment offer combines guaranteed returns with unusually rapid profits (+15)"
        ),
        array(
            array("investment_scam", "zero_risk_claim", "guaranteed_return_claim"),
            12,
            "Investment offer promises guaranteed returns with zero risk (+12)"
        ),
        array(
            array("job_scam", "advance_fee_scam"),
            12,
            "Job offer combined with an advance fee demand (+12)"
        ),
        array(
            array("fake_refund", "credential_request"),
            12,
            "Refund claim combined with a request for sensitive credentials (+12)"
        ),
        array(
            array("account_mule", "payment_demand"),
            12,
            "Use of a personal account combined with a money-transfer request (+12)"
        )
    );

    foreach ($rules as $rule) {
        $matched = true;

        foreach ($rule[0] as $category) {
            if (!$has($category)) {
                $matched = false;
                break;
            }
        }

        if ($matched) {
            $bonus += $rule[1];
            $details[] = $rule[2];
        }
    }

    return $bonus;
}


function scanMessage($message) {
    $messageResult = analyzeMessage($message);
    $urlResult = analyzeURLs($message);

    $score = $messageResult["score"];
    $bonusDetails = array();

    $score += calculateCombinationBonuses(
        $messageResult["categories"],
        $bonusDetails
    );

    // A URL alone is not proof of a scam.
    $urlBonus = min(count($urlResult["warnings"]) * 5, 15);
    $score += $urlBonus;

    if (
        $urlResult["count"] > 0 &&
        count($messageResult["categories"]) >= 2
    ) {
        $score += 8;
        $bonusDetails[] = "Link combined with multiple warning categories (+8)";
    }

    $score = min(100, max(0, $score));

    if ($score >= 60) {
        $risk = "HIGH RISK";
    } elseif ($score >= 30) {
        $risk = "MEDIUM RISK";
    } else {
        $risk = "LOW RISK";
    }

    return array(
        "score" => $score,
        "risk" => $risk,
        "messageFindings" => $messageResult["findings"],
        "combinationBonuses" => $bonusDetails,
        "urlCount" => $urlResult["count"],
        "urlWarnings" => $urlResult["warnings"]
    );
}

?>