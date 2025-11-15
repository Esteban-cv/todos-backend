// src/main/java/com/usersbackend/usersbackend/service/JwtService.java

package com.usersbackend.usersbackend.service;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import java.security.Key;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

@Service
public class JwtService {

    @Value("${application.security.jwt.secret-key}")
    private String secretKey;

    @Value("${application.security.jwt.expiration}")
    private long jwtExpiration;

    /**
     * Extrae el "username" (email en nuestro caso) del token.
     */
    public String extractUsername(String token) {
        return extractClaim(token, Claims::getSubject);
    }

    /**
     * Genera un token JWT para el usuario.
     */
    public String generateToken(UserDetails userDetails) {
        return generateToken(new HashMap<>(), userDetails);
    }

    /**
     * Valida si un token es correcto (le pertenece al usuario y no ha expirado).
     */
    public boolean isTokenValid(String token, UserDetails userDetails) {
        final String username = extractUsername(token);
        return (username.equals(userDetails.getUsername())) && !isTokenExpired(token);
    }

    /**
     * Verifica si el token ha expirado.
     */
    private boolean isTokenExpired(String token) {
        return extractExpiration(token).before(new Date());
    }

    /**
     * Extrae la fecha de expiración del token.
     */
    private Date extractExpiration(String token) {
        return extractClaim(token, Claims::getExpiration);
    }

    /**
     * Genera un token con claims (datos) extra.
     */
    public String generateToken(
            Map<String, Object> extraClaims,
            UserDetails userDetails
    ) {
        return Jwts
                .builder()
                // 1. Establecer los "claims" (datos) extra
                .setClaims(extraClaims)
                // 2. Establecer el "Subject" (el "dueño" del token, nuestro email)
                .setSubject(userDetails.getUsername())
                // 3. Establecer la fecha de emisión (ahora)
                .setIssuedAt(new Date(System.currentTimeMillis()))
                // 4. Establecer la fecha de expiración
                .setExpiration(new Date(System.currentTimeMillis() + jwtExpiration))
                // 5. Firmar el token con nuestra clave secreta (Algoritmo HS256)
                .signWith(getSigningKey(), SignatureAlgorithm.HS256)
                // 6. Construir el string final
                .compact();
    }

    /**
     * Método genérico para extraer un "claim" (dato) específico del token.
     */
    public <T> T extractClaim(String token, Function<Claims, T> claimsResolver) {
        final Claims claims = extractAllClaims(token);
        return claimsResolver.apply(claims);
    }

    /**
     * Parsea el token (valida la firma) y extrae TODOS los "claims" (datos).
     */
    private Claims extractAllClaims(String token) {
        return Jwts
                .parserBuilder()
                // 1. Establecer la clave secreta para validar la firma
                .setSigningKey(getSigningKey())
                .build()
                // 2. Parsear el token
                .parseClaimsJws(token)
                // 3. Obtener el "cuerpo" (los claims)
                .getBody();
    }

    /**
     * Obtiene la clave secreta (Key) a partir del string en Base64
     * de application.properties.
     */
    private Key getSigningKey() {
        byte[] keyBytes = Decoders.BASE64.decode(secretKey);
        return Keys.hmacShaKeyFor(keyBytes);
    }
}