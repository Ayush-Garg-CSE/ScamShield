
<?php

header("Content-Type: application/json");

require_once "analyzer.php";

try {

    $input = json_decode(file_get_contents("php://input"), true);

    $message = trim($input["message"] ?? "");

    if ($message === "") {
        http_response_code(400);
        echo json_encode(["error" => "Please enter a message."]);
        exit;
    }

    if (strlen($message) > 10000) {
        http_response_code(400);
        echo json_encode(["error" => "Message is too long."]);
        exit;
    }

    $result = scanMessage($message);

    echo json_encode($result);

} catch (Throwable $error) {

    http_response_code(500);

    echo json_encode([
        "error" => $error->getMessage()
    ]);
}
