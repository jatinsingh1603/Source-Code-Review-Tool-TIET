import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;

class Sample {
    Object case0(HttpSecurity http) throws Exception {
        // ruleid: java.session.csrf-disabled
        http.csrf().disable();
        return null;
    }

    Object case1(HttpSecurity http) throws Exception {
        // ruleid: java.session.csrf-disabled
        http.csrf(csrf -> csrf.disable());
        return null;
    }

    Object case2(HttpSecurity http) throws Exception {
        // ruleid: java.session.csrf-disabled
        http.csrf(AbstractHttpConfigurer::disable);
        return null;
    }

    Object case3(HttpSecurity http) throws Exception {
        // ok: java.session.csrf-disabled
        http.csrf(csrf -> csrf.ignoringRequestMatchers("/webhook"));
        return null;
    }
}
