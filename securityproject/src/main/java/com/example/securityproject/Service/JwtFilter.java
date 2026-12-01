package com.example.securityproject.Service;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Service;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@Service
public class JwtFilter extends OncePerRequestFilter {
    @Autowired
    JwtService jwtService;
    @Autowired
    ApplicationContext context;
    @Override
    public  void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {
        //Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI1IiwiaWF0IjoxNzk2MDI5MTIzLCJleHAiOjE3OTYwMjkyMzF9.bVZD1YTFDEMK7gT4wpdXDXkmgxOWrlkEjM6Ay2bbNr0
        String authorizationHeader = request.getHeader("Authorization");
        System.out.println("Authorization header : " + authorizationHeader);
        String token=null;
        String username=null;
        if(authorizationHeader!=null && authorizationHeader.startsWith("Bearer")){
            token=authorizationHeader.substring(7);
            System.out.println(token);
            username=jwtService.extractname(token);
        }
        if(username!=null && SecurityContextHolder.getContext().getAuthentication()==null){
            UserDetails userdetail=context.getBean(MyUserDetailService.class).loadUserByUsername(username);

            if(jwtService.validate(token,userdetail)){
                UsernamePasswordAuthenticationToken authtoken=new UsernamePasswordAuthenticationToken(userdetail,null,userdetail.getAuthorities());
                authtoken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
                SecurityContextHolder.getContext().setAuthentication(authtoken);
            }

        }
        filterChain.doFilter(request,response);

    }
}
