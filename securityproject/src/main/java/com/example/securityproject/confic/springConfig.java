package com.example.securityproject.confic;

import com.example.securityproject.Service.JwtFilter;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

@Configuration
@EnableWebSecurity
public class springConfig {
    @Autowired
    UserDetailsService userDetailsService;
    @Autowired
    JwtFilter jwtFilter;
    @Bean
    public SecurityFilterChain  securityFilterChain(HttpSecurity http) {

        http.csrf(customizer->customizer.disable())
        .authorizeHttpRequests(request->request.
                requestMatchers("/register","/login")
                .permitAll()
                .anyRequest().authenticated())
//        .formLogin(Customizer.withDefaults())
        .httpBasic(Customizer.withDefaults())
                .addFilterBefore(jwtFilter,UsernamePasswordAuthenticationFilter.class);
        return http.build();

    }

//    @Bean
//    public UserDetailsService  userDetailsService() {
//        UserDetails user1= User
//                .withDefaultPasswordEncoder()
//                .username("user1")
//                .password("1234")
//                .roles("user")
//                .build();
//
//        UserDetails user2=User
//                .withDefaultPasswordEncoder()
//                .username("user2")
//                .password("4321")
//                .roles("user")
//                .build();
//        UserDetails user3=User
//                .withDefaultPasswordEncoder()
//                .username("user3")
//                .password("0987")
//                .roles("user")
//                .build();
//        return new InMemoryUserDetailsManager(user1,user2,user3);
//    }

    @Bean
    public AuthenticationProvider authenticationManagerBean() throws Exception {
        DaoAuthenticationProvider provider=new DaoAuthenticationProvider(userDetailsService);
        provider.setPasswordEncoder(new BCryptPasswordEncoder(12));
        //*+provider.setPasswordEncoder(NoOpPasswordEncoder.getInstance());
        return provider;
    }
    @Bean
    public AuthenticationManager  authenticationManagerBean1(
            AuthenticationConfiguration configuration) throws Exception {
        return configuration.getAuthenticationManager();
    }



}
