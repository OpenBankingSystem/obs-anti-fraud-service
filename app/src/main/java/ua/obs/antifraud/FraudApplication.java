package ua.obs.antifraud;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;
import ua.obs.tls.HybridTls;

@SpringBootApplication
@ConfigurationPropertiesScan
public class FraudApplication {
    public static void main(String[] args) {
        HybridTls.require();
        SpringApplication.run(FraudApplication.class, args);
    }
}
