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

    } else {

        $username = trim($username);
        $user = user_find($username);

        if ($user && password_verify($password, $user['password_hash'])) {

            session_regenerate_id(true);

            $_SESSION['user_id'] = $user['id'];
            $_SESSION['username'] = $user['username'];

            unset($_SESSION['csrf_token']);

            header('Location: dashboard.php', true, 302);
            exit;

        } else {

            $error = 'Invalid username or password';
        }
    }
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <title>Login</title>
</head>
<body>

    <h1>Login</h1>

    <?php
    if ($error != '') {
        echo '<p>' . htmlspecialchars($error) . '</p>';
    }
    ?>

    <form method="post" action="login.php">

        <input type="hidden" name="csrf_token"
               value="<?php echo htmlspecialchars(csrf_token()); ?>">

        <label>Username
            <input name="username" required>
        </label><br>

        <label>Password
            <input type="password" name="password" required>
        </label><br>

        <button type="submit">Login</button>

    </form>

    <p><a href="register.php">Register</a></p>

</body>
</html>