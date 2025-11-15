// src/main/java/com/usersbackend/usersbackend/service/AuthService.java
package com.usersbackend.usersbackend.service;

import com.usersbackend.usersbackend.dto.auth.AuthResponse;
import com.usersbackend.usersbackend.dto.auth.LoginRequest;
import com.usersbackend.usersbackend.dto.auth.RegisterRequest;
import com.usersbackend.usersbackend.model.User;
import com.usersbackend.usersbackend.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder; // Inyectado desde ApplicationConfig
    private final JwtService jwtService; // Inyectado desde JwtService
    private final AuthenticationManager authenticationManager; // Inyectado desde ApplicationConfig

    /**
     * REGISTRO de un nuevo usuario
     */
    public AuthResponse register(RegisterRequest request) {
        // 1. Verificar si el email ya existe (opcional pero recomendado)
        if (userRepository.findByEmail(request.getEmail()).isPresent()) {
            throw new IllegalArgumentException("El email ya está en uso.");
        }

        // 2. Construir el objeto Usuario (con Lombok @Builder)
        var usuario = User.builder()
                .name(request.getName())
                .lastName(request.getLastName())
                .email(request.getEmail())
                .password(passwordEncoder.encode(request.getPassword()))
                .build();

        // 4. Guardar en la base de datos
        userRepository.save(usuario);

        // 5. Generar un token JWT para el usuario recién registrado
        var jwtToken = jwtService.generateToken(usuario);

        // 6. Devolver la respuesta con el token
        return AuthResponse.builder()
                .token(jwtToken)
                .build();
    }

    /**
     * LOGIN de un usuario existente
     */
    public AuthResponse login(LoginRequest request) {

        // 1. Autenticar al usuario con el "Jefe" (AuthenticationManager)
        // Esto usa por debajo el PasswordEncoder y el UserDetailsService que creamos.
        // Si el email o password son incorrectos, lanzará una excepción (BadCredentialsException)
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        request.getEmail(),
                        request.getPassword()
                )
        );

        // 2. Si la autenticación fue exitosa, buscamos al usuario
        // (Sabemos que existe, porque la autenticación no falló)
        var usuario = userRepository.findByEmail(request.getEmail())
                .orElseThrow(() -> new IllegalArgumentException("Error interno: Usuario no encontrado después del login"));

        // 3. Generar el token JWT para este usuario
        var jwtToken = jwtService.generateToken(usuario);

        // 4. Devolver la respuesta con el token
        return AuthResponse.builder()
                .token(jwtToken)
                .build();
    }
}