package com.gametrack.auth.controller;

import com.gametrack.auth.model.User;
import com.gametrack.auth.repository.UserRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.hibernate.annotations.DynamicUpdate;

import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Random;

@RestController
@RequestMapping("/api/auth")
@CrossOrigin(origins = "*")
public class AuthController {

    @Autowired
    private UserRepository userRepository;

    private BCryptPasswordEncoder passwordEncoder = new BCryptPasswordEncoder();

    // ==================== REGISTRO ====================
    @PostMapping("/register")
    public ResponseEntity<?> register(@RequestBody Map<String, String> request) {
        String username = request.get("username");
        String email = request.get("email");
        String password = request.get("password");

        if (username == null || username.trim().isEmpty()) {
            return ResponseEntity.badRequest().body("Username es requerido");
        }
        if (email == null || email.trim().isEmpty()) {
            return ResponseEntity.badRequest().body("Email es requerido");
        }
        if (password == null || password.length() < 6) {
            return ResponseEntity.badRequest().body("Password debe tener al menos 6 caracteres");
        }

        if (userRepository.existsByUsername(username)) {
            Map<String, String> error = new HashMap<>();
            error.put("error", "Username ya está en uso");
            return ResponseEntity.status(HttpStatus.CONFLICT).body(error);
        }

        if (userRepository.existsByEmail(email)) {
            Map<String, String> error = new HashMap<>();
            error.put("error", "Email ya está registrado");
            return ResponseEntity.status(HttpStatus.CONFLICT).body(error);
        }

        User newUser = new User();
        newUser.setUsername(username.trim());
        newUser.setEmail(email.trim());
        newUser.setPassword(passwordEncoder.encode(password));
        newUser.setDisplayName(username.trim());
        newUser.setCreatedAt(LocalDateTime.now());

        User savedUser = userRepository.save(newUser);

        Map<String, Object> response = new HashMap<>();
        response.put("id", savedUser.getId());
        response.put("username", savedUser.getUsername());
        response.put("email", savedUser.getEmail());
        response.put("displayName", savedUser.getDisplayName());
        response.put("createdAt", savedUser.getCreatedAt());
        response.put("message", "Usuario registrado exitosamente");

        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    // ==================== LOGIN ====================
    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody Map<String, String> request) {
        String username = request.get("username");
        String password = request.get("password");

        if (username == null || password == null) {
            Map<String, String> error = new HashMap<>();
            error.put("error", "Username y password requeridos");
            return ResponseEntity.badRequest().body(error);
        }

        User user = userRepository.findByUsername(username.trim()).orElse(null);

        if (user == null) {
            Map<String, String> error = new HashMap<>();
            error.put("error", "Usuario o contraseña incorrectos");
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(error);
        }

        if (!passwordEncoder.matches(password, user.getPassword())) {
            Map<String, String> error = new HashMap<>();
            error.put("error", "Usuario o contraseña incorrectos");
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(error);
        }

        Map<String, Object> response = new HashMap<>();
        response.put("id", user.getId());
        response.put("username", user.getUsername());
        response.put("email", user.getEmail());
        response.put("displayName", user.getDisplayName());
        response.put("message", "Login exitoso");

        return ResponseEntity.ok(response);
    }

    // ==================== VERIFICAR USERNAME ====================
    @GetMapping("/check-username/{username}")
    public ResponseEntity<Map<String, Boolean>> checkUsername(@PathVariable String username) {
        boolean exists = userRepository.existsByUsername(username);
        Map<String, Boolean> response = new HashMap<>();
        response.put("available", !exists);
        return ResponseEntity.ok(response);
    }

    // ==================== PRUEBA SIMPLE ====================
    @GetMapping("/test")
    public ResponseEntity<Map<String, String>> test() {
        Map<String, String> response = new HashMap<>();
        response.put("status", "ok");
        response.put("message", "✅ Auth Service funcionando!");
        response.put("timestamp", LocalDateTime.now().toString());
        return ResponseEntity.ok(response);
    }

    // ==================== RECUPERAR CONTRASEÑA ====================
    @PostMapping("/forgot-password")
    public ResponseEntity<?> forgotPassword(@RequestBody Map<String, String> request) {
        System.out.println("\n========== 🔐 FORGOT PASSWORD ==========");

        String email = request.get("email");

        if (email == null || email.trim().isEmpty()) {
            Map<String, String> error = new HashMap<>();
            error.put("error", "Email es requerido");
            return ResponseEntity.badRequest().body(error);
        }

        Optional<User> userOpt = userRepository.findByEmail(email.trim());

        Map<String, Object> response = new HashMap<>();

        if (userOpt.isPresent()) {
            User user = userOpt.get();

            Random rand = new Random();
            int tokenNumber = 100000 + rand.nextInt(900000);
            String token = String.valueOf(tokenNumber);

            System.out.println("📧 Email solicitado: " + email);
            System.out.println("👤 Usuario encontrado: " + user.getUsername());
            System.out.println("🔢 Token generado: " + token);
            System.out.println("✅ Token válido para reset-password");

            response.put("message", "Si el email existe, recibirás instrucciones para recuperar tu contraseña");
            response.put("token", token);
            response.put("demo_mode", true);

        } else {
            response.put("message", "Si el email existe, recibirás instrucciones para recuperar tu contraseña");
            System.out.println("📭 Email NO encontrado: " + email);
        }

        System.out.println("========== 🔐 FIN FORGOT PASSWORD ==========\n");
        return ResponseEntity.ok(response);
    }

    // ==================== RESTABLECER CONTRASEÑA ====================
    @PostMapping("/reset-password")
    @Transactional
    public ResponseEntity<?> resetPassword(@RequestBody Map<String, String> request) {
        System.out.println("\n" + "=".repeat(50));
        System.out.println("🚀 RESET PASSWORD - INICIANDO");
        System.out.println("=".repeat(50));

        System.out.println("📦 Request JSON recibido: " + request);

        String email = request.get("email");
        String token = request.get("token");
        String newPassword = request.get("newPassword");
        String confirmPassword = request.get("confirmPassword");

        // DEBUG DETALLADO
        System.out.println("\n🔍 DEBUG DE CAMPOS RECIBIDOS:");
        System.out.println("  📧 Email: " + (email != null ? email : "NULL"));
        System.out.println("  🔑 Token: " + (token != null ? token : "NULL"));
        System.out.println("  🔒 Nueva contraseña: " + (newPassword != null ? "[PRESENTE]" : "NULL"));
        System.out.println("  🔒 Confirmar contraseña: " + (confirmPassword != null ? "[PRESENTE]" : "NULL"));

        // ========== VALIDACIONES ==========
        if (email == null || email.trim().isEmpty()) {
            System.out.println("❌ VALIDACIÓN: Email vacío");
            Map<String, String> error = new HashMap<>();
            error.put("error", "Email es requerido");
            return ResponseEntity.badRequest().body(error);
        }

        if (token == null || token.trim().isEmpty()) {
            System.out.println("❌ VALIDACIÓN: Token vacío");
            Map<String, String> error = new HashMap<>();
            error.put("error", "Código de verificación es requerido");
            return ResponseEntity.badRequest().body(error);
        }

        if (newPassword == null || newPassword.trim().isEmpty()) {
            System.out.println("❌ VALIDACIÓN: Nueva contraseña vacía");
            Map<String, String> error = new HashMap<>();
            error.put("error", "Nueva contraseña es requerida");
            return ResponseEntity.badRequest().body(error);
        }

        if (confirmPassword == null || confirmPassword.trim().isEmpty()) {
            System.out.println("❌ VALIDACIÓN: Confirmación vacía");
            Map<String, String> error = new HashMap<>();
            error.put("error", "Confirmar contraseña es requerido");
            return ResponseEntity.badRequest().body(error);
        }

        if (!newPassword.equals(confirmPassword)) {
            System.out.println("❌ VALIDACIÓN: Contraseñas no coinciden");
            Map<String, String> error = new HashMap<>();
            error.put("error", "Las contraseñas no coinciden");
            return ResponseEntity.badRequest().body(error);
        }

        if (newPassword.length() < 6) {
            System.out.println("❌ VALIDACIÓN: Contraseña muy corta");
            Map<String, String> error = new HashMap<>();
            error.put("error", "La contraseña debe tener al menos 6 caracteres");
            return ResponseEntity.badRequest().body(error);
        }

        // ========== BUSCAR USUARIO ==========
        System.out.println("\n🔎 BUSCANDO USUARIO EN BD:");
        System.out.println("  Email a buscar: '" + email.trim() + "'");

        Optional<User> userOpt = userRepository.findByEmail(email.trim());

        if (userOpt.isEmpty()) {
            System.out.println("❌ ERROR: Usuario NO encontrado en BD");
            Map<String, String> error = new HashMap<>();
            error.put("error", "Usuario no encontrado");
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(error);
        }

        User user = userOpt.get();
        System.out.println("✅ USUARIO ENCONTRADO:");
        System.out.println("  ID: " + user.getId());
        System.out.println("  Username: " + user.getUsername());
        System.out.println("  Email: " + user.getEmail());
        System.out.println("  Password actual (hash): " +
                (user.getPassword() != null ? user.getPassword().substring(0, 20) + "..." : "NULL"));

        // ========== VALIDAR TOKEN ==========
        System.out.println("\n🔐 VALIDANDO TOKEN:");
        System.out.println("  Token recibido: '" + token + "'");
        System.out.println("  Longitud: " + token.length());
        System.out.println("  Es numérico: " + token.matches("\\d+"));

        boolean tokenValido = false;

        if (token.matches("\\d{6}")) {
            tokenValido = true;
            System.out.println("✅ Token válido: 6 dígitos numéricos");
        } else if (token.equals("123456")) {
            tokenValido = true;
            System.out.println("✅ Token válido: demo 123456");
        } else {
            System.out.println("❌ Token inválido: no es de 6 dígitos");
        }

        if (!tokenValido) {
            Map<String, String> error = new HashMap<>();
            error.put("error", "Código de verificación inválido");
            error.put("detalle", "Debe ser un código de 6 dígitos numéricos");
            return ResponseEntity.badRequest().body(error);
        }

        // ========== ACTUALIZAR CONTRASEÑA ==========
        System.out.println("\n🔄 PROCESANDO ACTUALIZACIÓN:");
        System.out.println("  Nueva contraseña (texto): " + newPassword);

        try {
            // 1. Generar hash BCrypt
            String hashedPassword = passwordEncoder.encode(newPassword);
            System.out.println("  Hash BCrypt generado: " + hashedPassword.substring(0, 20) + "...");
            System.out.println("  Longitud hash: " + hashedPassword.length());

            // 2. Guardar hash anterior para comparación
            String oldHash = user.getPassword();
            System.out.println("  Hash anterior: " + (oldHash != null ? oldHash.substring(0, 20) + "..." : "NULL"));

            // 3. Actualizar objeto
            user.setPassword(hashedPassword);
            System.out.println("  ✅ Password actualizado en objeto User");

            // 4. Guardar en BD
            System.out.println("  💾 Guardando en base de datos...");
            User savedUser = userRepository.save(user);
            System.out.println("  ✅ User guardado. ID: " + savedUser.getId());

            // 5. Verificación directa en BD
            System.out.println("  🔍 Verificando en BD...");
            Optional<User> verifiedUser = userRepository.findById(user.getId());
            if (verifiedUser.isPresent()) {
                User verified = verifiedUser.get();
                String newHashInDB = verified.getPassword();
                System.out.println("  Hash en BD después de save: " +
                        (newHashInDB != null ? newHashInDB.substring(0, 20) + "..." : "NULL"));

                boolean iguales = newHashInDB.equals(hashedPassword);
                System.out.println("  ¿Hash coincide con generado?: " + (iguales ? "✅ SÍ" : "❌ NO"));

                if (!iguales) {
                    System.out.println("  ⚠️  ADVERTENCIA: Hash no coincide!");
                    System.out.println("  Generado: " + hashedPassword);
                    System.out.println("  En BD: " + newHashInDB);
                }
            }

            System.out.println("\n" + "=".repeat(50));
            System.out.println("✅ CONTRASEÑA ACTUALIZADA EXITOSAMENTE");
            System.out.println("  Usuario: " + user.getUsername());
            System.out.println("  Email: " + user.getEmail());
            System.out.println("  Token usado: " + token);
            System.out.println("=".repeat(50) + "\n");

            // Respuesta
            Map<String, Object> response = new HashMap<>();
            response.put("message", "Contraseña actualizada exitosamente");
            response.put("username", user.getUsername());
            response.put("email", user.getEmail());
            response.put("timestamp", LocalDateTime.now().toString());

            return ResponseEntity.ok(response);

        } catch (Exception e) {
            System.err.println("\n💥 ERROR CRÍTICO:");
            System.err.println("  Mensaje: " + e.getMessage());
            System.err.println("  Tipo: " + e.getClass().getName());
            e.printStackTrace();

            Map<String, String> error = new HashMap<>();
            error.put("error", "Error interno del servidor");
            error.put("detalle", e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(error);
        }
    }
}