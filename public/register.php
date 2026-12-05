<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';

session_start();

$error = '';

if ($_SERVER['REQUEST_METHOD'] == 'POST') {

    $token = $_POST['csrf_token'] ?? null;

    if (!is_string($token) || !csrf_validate($token)) {
        http_response_code(403);
        exit('Invalid CSRF token');
    }

    $username = $_POST['username'] ?? '';
    $password = $_POST['password'] ?? '';

    if (!is_string($username) || !is_string($password)) {

        $error = 'Invalid input';

    } elseif (trim($username) == '' || $password == '' ||
              strlen($username) > 50 || strlen($password) > 72 ||
              strpos($password, "\0") !== false) {

        $error = 'Invalid username or password';

    } else {

        $username = trim($username);

        if (user_create($username, $password)) {

            header('Location: login.php', true, 302);
            exit;

        } else {
            $error = 'Username already exists';
        }
    }
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <title>Register</title>
</head>
<body>

    <h1>Register</h1>

    <?php
    if ($error != '') {
        echo '<p>' . htmlspecialchars($error) . '</p>';
    }
    ?>

    <form method="post" action="register.php">

        <input type="hidden" name="csrf_token"
               value="<?php echo htmlspecialchars(csrf_token()); ?>">

        <label>Username
            <input name="username" required>
        </label><br>

        <label>Password
            <input type="password" name="password" required>
        </label><br>

        <button type="submit">Register</button>

    </form>

    <p><a href="login.php">Login</a></p>

</body>
</html>