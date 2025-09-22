<?php
session_start();
include("conexion.php");

if ($_SERVER["REQUEST_METHOD"] == "POST") {
    $username = $_POST["username"];
    $password = $_POST["password"];

    // 1. Buscar usuario en la base de datos
    $stmt = $conn->prepare("SELECT role, password, intentos_fallidos, bloqueado_hasta FROM users WHERE username=?");
    $stmt->bind_param("s", $username);
    $stmt->execute();
    $result = $stmt->get_result();

    // 2. Si no existe, lo creamos automáticamente
    if ($result->num_rows == 0) {
        $insert = $conn->prepare("INSERT INTO users (username, password, role, intentos_fallidos, bloqueado_hasta) VALUES (?, 'dummy', 'Cliente', 0, NULL)");
        $insert->bind_param("s", $username);
        $insert->execute();
        $insert->close();

        // Volvemos a hacer la consulta
        $stmt->execute();
        $result = $stmt->get_result();
    }

    $user = $result->fetch_assoc();
    $ahora = new DateTime();
    $bloqueado_hasta = $user['bloqueado_hasta'] ? new DateTime($user['bloqueado_hasta']) : null;

    // 3. Revisar si está bloqueado
    if ($bloqueado_hasta && $ahora < $bloqueado_hasta) {
        header("Location: unauthorized.html");
        exit();
    }

    // 4. Verificar contraseña
    if ($password === $user['password']) {
        // Contraseña correcta → reiniciar intentos
        $reset_stmt = $conn->prepare("UPDATE users SET intentos_fallidos = 0, bloqueado_hasta = NULL WHERE username = ?");
        $reset_stmt->bind_param("s", $username);
        $reset_stmt->execute();
        $reset_stmt->close();

        // Redirigir según rol
        switch ($user['role']) {
            case "Admin_Software":
                header("Location: Admin_Software.html");
                exit();
            case "admin":
                header("Location: admin.html");
                exit();
            case "Cliente":
                header("Location: Cliente.html");
                exit();
            case "tecnico":
                header("Location: tecnico.html");
                exit();
            case "Marketing":
                header("Location: Marketing.html");
                exit();
            default:
                header("Location: unauthorized.html");
                exit();
        }
    } else {
        // Contraseña incorrecta → aumentar intentos
        $nuevos_intentos = $user['intentos_fallidos'] + 1;

        if ($nuevos_intentos >= 3) {
            // Bloquear por 15 minutos
            $tiempo_bloqueo = (new DateTime())->add(new DateInterval('PT15M'))->format('Y-m-d H:i:s');
            $lock_stmt = $conn->prepare("UPDATE users SET intentos_fallidos = ?, bloqueado_hasta = ? WHERE username = ?");
            $lock_stmt->bind_param("iss", $nuevos_intentos, $tiempo_bloqueo, $username);
            $lock_stmt->execute();
            $lock_stmt->close();

            // 🔹 Redirigir a unauthorized.html
            header("Location: unauthorized.html");
            exit();
        } else {
            // Solo incrementar contador
            $update_stmt = $conn->prepare("UPDATE users SET intentos_fallidos = ? WHERE username = ?");
            $update_stmt->bind_param("is", $nuevos_intentos, $username);
            $update_stmt->execute();
            $update_stmt->close();
            echo "Usuario o contraseña incorrectos.";
        }
    }

    $stmt->close();
}
$conn->close();
?>
