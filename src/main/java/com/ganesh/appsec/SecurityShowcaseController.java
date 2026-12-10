package com.ganesh.appsec;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.owasp.html.PolicyFactory;
import org.owasp.html.Sanitizers;
import org.springframework.expression.EvaluationContext;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.SimpleEvaluationContext;
import org.springframework.expression.spel.support.StandardEvaluationContext;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/v1/showcase")
public class SecurityShowcaseController {

    private final ExpressionParser spelParser = new SpelExpressionParser();
    private final PolicyFactory htmlSanitizer = Sanitizers.FORMATTING.and(Sanitizers.LINKS);
    private final BCryptPasswordEncoder passwordEncoder = new BCryptPasswordEncoder(12);

    // =========================================================================
    // 1. SPRING EXPRESSION LANGUAGE (SpEL) INJECTION
    // =========================================================================

    // VULNERABLE: StandardEvaluationContext allows arbitrary Java class execution (RCE)
    // Attack payload: ?expression=T(java.lang.Runtime).getRuntime().exec('whoami')
    @GetMapping("/vulnerable/spel")
    public ResponseEntity<String> vulnerableSpel(@RequestParam String expression) {
        EvaluationContext context = new StandardEvaluationContext();
        String result = spelParser.parseExpression(expression).getValue(context, String.class);
        return ResponseEntity.ok("Result: " + result);
    }

    // SECURE: Strict allowlist + SimpleEvaluationContext blocks T(...) class & method invocation
    @GetMapping("/secure/spel")
    public ResponseEntity<String> secureSpel(@RequestParam String expression) {
        if (!expression.matches("^[0-9+\\-*/(). ]+$")) {
            return ResponseEntity.badRequest().body("Rejected: Invalid expression characters");
        }
        EvaluationContext safeContext = SimpleEvaluationContext.forReadOnlyDataBinding().build();
        String result = spelParser.parseExpression(expression).getValue(safeContext, String.class);
        return ResponseEntity.ok("Safe Result: " + result);
    }

    // =========================================================================
    // 2. CROSS-SITE SCRIPTING (XSS)
    // =========================================================================

    // VULNERABLE: Unsanitized user input reflected directly
    @GetMapping("/vulnerable/comment")
    public ResponseEntity<String> vulnerableXss(@RequestParam String comment) {
        return ResponseEntity.ok("<div>User Comment: " + comment + "</div>");
    }

    // SECURE: OWASP HTML Sanitizer strips <script> tags & event handlers + JSON response
    @GetMapping("/secure/comment")
    public ResponseEntity<Map<String, String>> secureXss(@RequestParam String comment) {
        String cleanComment = htmlSanitizer.sanitize(comment);
        return ResponseEntity.ok(Map.of("sanitizedComment", cleanComment));
    }

    // =========================================================================
    // 3. BROKEN AUTHENTICATION (Weak Hashing & Session Fixation)
    // =========================================================================

    // VULNERABLE: Plaintext password comparison & reusing existing session ID
    @PostMapping("/vulnerable/login")
    public ResponseEntity<String> vulnerableLogin(@RequestParam String password, HttpSession session) {
        if ("admin123".equals(password)) {
            session.setAttribute("USER", "admin");
            return ResponseEntity.ok("Logged in with unrotated session: " + session.getId());
        }
        return ResponseEntity.status(401).body("Invalid credentials");
    }

    // SECURE: BCrypt salted password verification + session rotation on login
    @PostMapping("/secure/login")
    public ResponseEntity<String> secureLogin(@RequestParam String rawPassword,
                                              @RequestParam String storedBcryptHash,
                                              HttpServletRequest request) {
        if (!passwordEncoder.matches(rawPassword, storedBcryptHash)) {
            return ResponseEntity.status(401).body("Invalid credentials");
        }
        // Prevent Session Fixation by invalidating old session and issuing a new ID
        HttpSession oldSession = request.getSession(false);
        if (oldSession != null) {
            oldSession.invalidate();
        }
        HttpSession newSession = request.getSession(true);
        newSession.setAttribute("AUTHENTICATED_USER", "ganesh");
        return ResponseEntity.ok("Authenticated securely with rotated session ID");
    }
}
