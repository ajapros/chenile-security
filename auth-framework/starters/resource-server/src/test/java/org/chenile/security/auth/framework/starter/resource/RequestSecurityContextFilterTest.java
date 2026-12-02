package org.chenile.security.auth.framework.starter.resource;

import jakarta.servlet.FilterChain;
import org.chenile.security.auth.framework.security.RequestSecurityContext;
import org.chenile.security.auth.framework.security.RequestSecurityContextHolder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class RequestSecurityContextFilterTest {

    private final RequestSecurityContextHolder holder = new RequestSecurityContextHolder();
    private final RequestSecurityContextFilter filter = new RequestSecurityContextFilter(holder);
    private final AtomicReference<RequestSecurityContext> seen = new AtomicReference<>();
    private final FilterChain chain = (request, response) -> seen.set(holder.getRequired());

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void aMatchingTenantHeaderPassesAndTheContextIsAvailable() throws Exception {
        authenticateIn("acme");
        MockHttpServletResponse response = run("x-chenile-tenant-id", "acme");

        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(seen.get().tenantId()).isEqualTo("acme");
        assertThat(seen.get().userId()).isEqualTo("asha");
        assertThatThrownBy(holder::getRequired).isInstanceOf(IllegalStateException.class);   // cleared after
    }

    @Test
    void noRelayedTenantHeaderPasses() throws Exception {
        authenticateIn("acme");
        MockHttpServletResponse response = run(null, null);

        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(seen.get().headerTenantId()).isNull();
    }

    @Test
    void aForgedChenileTenantHeaderIsRefused() throws Exception {
        authenticateIn("beta");
        MockHttpServletResponse response = run("x-chenile-tenant-id", "acme");

        assertThat(response.getStatus()).isEqualTo(403);
        assertThat(seen.get()).isNull();                       // the request went no further
    }

    @Test
    void aForgedLegacyTenantHeaderIsRefused() throws Exception {
        authenticateIn("beta");
        MockHttpServletResponse response = run("x-tenant-id", "acme");

        assertThat(response.getStatus()).isEqualTo(403);
        assertThat(seen.get()).isNull();
    }

    @Test
    void thePlatformTenantMayActForAnyTenant() throws Exception {
        authenticateIn("platform");
        MockHttpServletResponse response = run("x-chenile-tenant-id", "acme");

        assertThat(response.getStatus()).isEqualTo(200);
    }

    @Test
    void anUnauthenticatedRequestIsLeftToSpringSecurity() throws Exception {
        MockHttpServletResponse response = run("x-chenile-tenant-id", "acme");

        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(seen.get()).isNull();
    }

    private MockHttpServletResponse run(String header, String value) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/orders");
        if (header != null) request.addHeader(header, value);
        MockHttpServletResponse response = new MockHttpServletResponse();
        FilterChain recording = (req, res) -> {
            if (SecurityContextHolder.getContext().getAuthentication() != null) chain.doFilter(req, res);
        };
        filter.doFilter(request, response, recording);
        return response;
    }

    private void authenticateIn(String realm) {
        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "none")
                .issuer("http://localhost:9000/realms/" + realm)
                .subject("asha")
                .claim("user_id", "asha")
                .build();
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(jwt));
    }
}
