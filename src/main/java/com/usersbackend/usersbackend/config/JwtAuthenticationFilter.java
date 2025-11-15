// src/main/java/com/usersbackend/usersbackend/config/JwtAuthenticationFilter.java

package com.usersbackend.usersbackend.config;

import com.usersbackend.usersbackend.service.JwtService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.lang.NonNull;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@Component
@RequiredArgsConstructor
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtService jwtService;
    private final UserDetailsService userDetailsService;

    @Override
    protected void doFilterInternal(
            @NonNull HttpServletRequest request,
            @NonNull HttpServletResponse response,
            @NonNull FilterChain filterChain
    ) throws ServletException, IOException {

        // 1. Obtener la cabecera "Authorization"
        final String authHeader = request.getHeader("Authorization");

        // 2. Si no hay cabecera, o no empieza con "Bearer ", pasamos al siguiente filtro
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            filterChain.doFilter(request, response); // Seguir con la cadena de filtros
            return; // No hacemos nada más
        }

        // 3. Extraer el token (la parte que viene después de "Bearer ")
        final String jwt = authHeader.substring(7); // "Bearer ".length() == 7

        // 4. Extraer el email (username) del token usando nuestro JwtService
        final String userEmail = jwtService.extractUsername(jwt);

        // 5. Validar el token
        // Si tenemos email Y el usuario NO está autenticado en el contexto actual...
        if (userEmail != null && SecurityContextHolder.getContext().getAuthentication() == null) {

            // 6. Cargamos el usuario de la base de datos
            UserDetails userDetails = this.userDetailsService.loadUserByUsername(userEmail);

            // 7. Si el token es válido (le pertenece a este usuario y no ha expirado)
            if (jwtService.isTokenValid(jwt, userDetails)) {

                // 8. Creamos un "token de autenticación" para Spring Security
                UsernamePasswordAuthenticationToken authToken = new UsernamePasswordAuthenticationToken(
                        userDetails,
                        null, // Credenciales (password) van null, ya validamos con el token
                        userDetails.getAuthorities()
                );

                // 9. Le añadimos los detalles del request (IP, etc.)
                authToken.setDetails(
                        new WebAuthenticationDetailsSource().buildDetails(request)
                );

                // 10. ¡AQUÍ OCURRE LA MAGIA!
                // Actualizamos el "SecurityContextHolder"
                // Esto le dice a Spring Security: "Este usuario está AUTENTICADO para esta petición"
                SecurityContextHolder.getContext().setAuthentication(authToken);
            }
        }

        // 11. Pasamos la petición (y el response) al siguiente filtro de la cadena
        filterChain.doFilter(request, response);
    }
}