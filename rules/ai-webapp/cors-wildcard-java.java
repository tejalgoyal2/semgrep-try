import org.springframework.web.bind.annotation.CrossOrigin;

class ScanController {
    // ruleid: cors-wildcard-java
    @CrossOrigin
    public String list() { return "[]"; }

    // ok: cors-wildcard-java
    @CrossOrigin(origins = "https://clearance.example.com")
    public String get() { return "{}"; }
}

class WebConfig {
    void addCorsMappings(CorsRegistry registry) {
        // ruleid: cors-wildcard-java
        registry.addMapping("/api/**").allowedOrigins("*");
        // ok: cors-wildcard-java
        registry.addMapping("/api/**").allowedOrigins("https://clearance.example.com");
    }
}
