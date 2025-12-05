package com.example.jwtDemo;

import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.UnsupportedJwtException;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.security.Key;
import java.util.Date;


@Component
public class JwtUtils {

    public static final Logger log = LoggerFactory.getLogger(JwtUtils.class);

    @Value("${spring.app.jwtExpirationsInMS}")
    public int jwtExpirationsInMS;

    @Value("${spring.app.jwtSecret}")
    public String jwtSecret;

    // getting jwt from headers
    public String getJWTFromHeader(HttpServletRequest Request) {
        String bearerToken = Request.getHeader("Authorization");
        log.debug("Authorization header is {}", bearerToken);
        if (bearerToken != null && bearerToken.startsWith("Bearer ")) {
            return bearerToken.substring(7);
        }
        return null;
    }
    //generating token from username

    public String generateTokenFromUsername(UserDetails userDetails) {
        String username = userDetails.getUsername();
        return Jwts.builder().setSubject(username)
                .issuedAt(new Date())
                .expiration(new Date(new Date().getTime() + jwtExpirationsInMS))
                .signWith(key())
                .compact();

    }
    // generating username from jwt token

    public String generateUserNameFromToken(String token) {

        return Jwts.parser().verifyWith((SecretKey) key())
                .build()
                .parseSignedClaims(token)
                .getPayload().getSubject();
    }

    //generate signing key

    public Key key() {
        return Keys.hmacShaKeyFor(
                Decoders.BASE64.decode(jwtSecret)
        );
    }

    public boolean validateJwtToken(String authToken) {
        try{
            System.out.println("VALIDATING JWT TOKEN");
            Jwts.parser().verifyWith((SecretKey) key()).build().parseClaimsJws(authToken);
                return true;
        }  catch (MalformedJwtException e) {
            log.error("Invalid JWT token : {}" + e.getMessage());
        }
        catch (ExpiredJwtException e) {
            log.error("Expired JWT token : {}" + e.getMessage());
        }
        catch (UnsupportedJwtException e) {
            log.error("Unsupporte JWT token : {}" + e.getMessage());
        }catch (IllegalArgumentException e) {
            log.error("JWT claims string is empty : {}" + e.getMessage());
        }
        return false;
    }

    //validate jwt token
}
