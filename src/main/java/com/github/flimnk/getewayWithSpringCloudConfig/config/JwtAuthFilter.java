package com.github.flimnk.getewayWithSpringCloudConfig.config;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;

import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.stereotype.Component;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;


@Component
@RequiredArgsConstructor
public class JwtAuthFilter implements WebFilter {

    @Value("${jwt.secret}")
    private String secret;

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {

        String path = exchange.getRequest().getURI().getPath();
        System.out.println("[JWT FILTER] Requisição recebida: " + path);

        // ROTAS PÚBLICAS
        if (path.startsWith("/auth")) {
            System.out.println("[JWT FILTER] Rota pública. Permitindo acesso.");
            return chain.filter(exchange);
        }

        String authHeader = exchange.getRequest().getHeaders().getFirst("Authorization");
        System.out.println("[JWT FILTER] Authorization header: " + authHeader);

        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            System.out.println("[JWT FILTER] Nenhum token ou formato inválido.");
            exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
            return exchange.getResponse().setComplete();
        }

        String token = authHeader.replace("Bearer ", "");
        System.out.println("[JWT FILTER] Token recebido: " + token);

        try {
            Claims claims = Jwts.parserBuilder()
                    .setSigningKey(Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8)))
                    .build()
                    .parseClaimsJws(token)
                    .getBody();

            System.out.println("[JWT FILTER] Token válido!");
            System.out.println("[JWT FILTER] Subject: " + claims.getSubject());
            System.out.println("[JWT FILTER] Role: " + claims.get("role"));

            ServerHttpRequest newRequest = exchange.getRequest()
                    .mutate()
                    .header("X-User-Email", claims.getSubject())
                    .header("X-User-Role", claims.get("role").toString())
                    .build();

            System.out.println("[JWT FILTER] Headers injetados. Prosseguindo para o serviço...");

            return chain.filter(exchange.mutate().request(newRequest).build());

        } catch (Exception ex) {
            System.out.println("[JWT FILTER] ERRO ao validar token!");
            ex.printStackTrace();
            exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
            return exchange.getResponse().setComplete();
        }
    }


}
