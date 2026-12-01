package com.example.securityproject.Service;

import com.example.securityproject.model.User;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import lombok.Data;
import org.antlr.v4.runtime.Token;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.security.Key;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;

@Service
public class JwtService {

    public String getToken(String username) {
        Map<String,Object> claims=new HashMap<>();

        return Jwts.builder().claims().add(claims).subject(username)
                .issuedAt(new Date(System.currentTimeMillis()))
                .expiration(new Date(System.currentTimeMillis()+60*60*1000))
                .and().signWith(getKey()).compact();
    }
    private String key="rEs1lgD1TpxSorVthopuoDVw5iAmRXNwHxO3MWtbdS2";
    private SecretKey getKey() {
        byte[] encodedKey = Decoders.BASE64.decode(key);
        return Keys.hmacShaKeyFor(encodedKey);
    }

    public String extractname(String token) {
      return extractclaims(token).getSubject();
    }
    public Claims extractclaims(String token){
        return Jwts
                .parser()
                .verifyWith(getKey())
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    public boolean validate(String token,UserDetails userdetail) {
        String username=extractname(token);
        return username.equals(userdetail.getUsername()) && !istokenexpired(token);

    }

    private boolean istokenexpired(String token) {
        return extractclaims(token).getExpiration().before(new Date());
    }
}
