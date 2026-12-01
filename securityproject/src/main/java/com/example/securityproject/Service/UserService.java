package com.example.securityproject.Service;

import com.example.securityproject.Userrepo;
import com.example.securityproject.model.User;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class UserService {
    @Autowired
    Userrepo userrepo;
    @Autowired
            AuthenticationManager authenticationManager;
    @Autowired
            JwtService jwtService;
    BCryptPasswordEncoder encoder=new BCryptPasswordEncoder(12);
    public String addUser(User user){
        user.setPassword(encoder.encode(user.getPassword()));
        userrepo.save(user);
        return "success";
    }

    public String verify(User user) {
        Authentication authentication=authenticationManager
                .authenticate(
                        new UsernamePasswordAuthenticationToken(
                                user.getName(),user.getPassword()));
        if(authentication.isAuthenticated()){
            return jwtService.getToken(user.getName());
        }else{
            return "fail";
        }
    }
}
