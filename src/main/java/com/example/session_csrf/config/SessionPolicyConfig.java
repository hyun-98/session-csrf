package com.example.session_csrf.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@EnableWebSecurity
public class SessionPolicyConfig {

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public UserDetailsService userDetailsService() {
        return new InMemoryUserDetailsManager(
                User.builder()
                        .username("user")
                        .password(passwordEncoder().encode("password"))
                        .roles("USER")
                        .build(),
                User.builder()
                        .username("admin")
                        .password(passwordEncoder().encode("admin"))
                        .roles("ADMIN")
                        .build()
        );
    }

    /**
     * IF_REQUIRED 정책 (기본값) - 일반적인 웹 애플리케이션
     */
    @Bean
    public SecurityFilterChain ifRequiredFilterChain(HttpSecurity http) throws Exception {
        return http
                .securityMatcher("/if-required/**")
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/if-required/login", "/if-required/public/**").permitAll()
                        .anyRequest().authenticated()
                )
                .formLogin(form -> form
                        .loginPage("/if-required/login")
                        .loginProcessingUrl("/if-required/authenticate")
                        .defaultSuccessUrl("/if-required/dashboard")
                        .permitAll()
                )
                .sessionManagement(session -> session
                        .sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED)
                        .sessionFixation().migrateSession() // 세션 고정 공격 방지
                        .maximumSessions(1) // 동시 세션 1개로 제한
                        .maxSessionsPreventsLogin(false) // 새 로그인 시 기존 세션 만료
                )
                .csrf(csrf -> csrf
                        .ignoringRequestMatchers("/if-required/login") // 로그인 페이지는 CSRF 제외
                )
                .build();
    }

    /**
     * ALWAYS 정책 - 모든 요청에 세션 생성
     */
    @Bean
    public SecurityFilterChain alwaysFilterChain(HttpSecurity http) throws Exception {
        return http
                .securityMatcher("/always/**")
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/always/login", "/always/public/**").permitAll()
                        .anyRequest().authenticated()
                )
                .formLogin(form -> form
                        .loginPage("/always/login")
                        .loginProcessingUrl("/always/authenticate")
                        .defaultSuccessUrl("/always/dashboard")
                        .permitAll()
                )
                .sessionManagement(session -> session
                        .sessionCreationPolicy(SessionCreationPolicy.ALWAYS)
                )
                .build();
    }

    /**
     * NEVER 정책 - Spring Security는 세션을 생성하지 않음
     */
    @Bean
    public SecurityFilterChain neverFilterChain(HttpSecurity http) throws Exception {
        return http
                .securityMatcher("/never/**")
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/never/login", "/never/public/**").permitAll()
                        .anyRequest().authenticated()
                )
                .formLogin(form -> form
                        .loginPage("/never/login")
                        .loginProcessingUrl("/never/authenticate")
                        .defaultSuccessUrl("/never/dashboard")
                        .permitAll()
                )
                .sessionManagement(session -> session
                        .sessionCreationPolicy(SessionCreationPolicy.NEVER)
                )
                .build();
    }

    /**
     * STATELESS 정책 - 세션 사용 안함, REST API용
     */
    @Bean
    public SecurityFilterChain statelessFilterChain(HttpSecurity http) throws Exception {
        return http
                .securityMatcher("/api/**")
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/api/public/**").permitAll()
                        .anyRequest().authenticated()
                )
                .httpBasic(httpBasic -> httpBasic.realmName("API"))
                .sessionManagement(session -> session
                        .sessionCreationPolicy(SessionCreationPolicy.STATELESS)
                )
                .csrf(csrf -> csrf.disable()) // REST API는 CSRF 비활성화
                .build();
    }
}

