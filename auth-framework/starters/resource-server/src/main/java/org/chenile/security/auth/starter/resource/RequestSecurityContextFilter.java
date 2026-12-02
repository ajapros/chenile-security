package org.chenile.security.auth.framework.starter.resource;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.chenile.security.auth.framework.security.IssuerTenantResolver;
import org.chenile.security.auth.framework.security.JwtClaimUtils;
import org.chenile.security.auth.framework.security.RequestSecurityContext;
import org.chenile.security.auth.framework.security.RequestSecurityContextHolder;
import org.chenile.security.auth.framework.security.TenantAccessPolicy;
import org.springframework.core.Ordered;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;

/**
 * Builds the {@link RequestSecurityContext} for a request authenticated with a JWT and refuses the request with
 * 403 when a relayed tenant header ({@code x-chenile-tenant-id} or {@code x-tenant-id}) names a different tenant
 * from the token's (the platform tenant may act for any tenant).<br/>
 * The starter registers it as a servlet filter ordered just after Spring Security's filter chain, so it runs for
 * every authenticated request without application code. An application may also place it inside its own
 * {@code SecurityFilterChain}, e.g. {@code .addFilterAfter(filter, BearerTokenAuthenticationFilter.class)}; being a
 * {@link OncePerRequestFilter}, it then runs only once.
 */
public class RequestSecurityContextFilter extends OncePerRequestFilter implements Ordered {

    static final String CHENILE_TENANT_HEADER = "x-chenile-tenant-id";
    static final String TENANT_HEADER = "x-tenant-id";
    static final String USER_HEADER = "x-user-id";
    static final String ACLS_HEADER = "x-acls";
    /** Spring Security's filter chain is registered at -100; run just after it, inside its security context. */
    static final int ORDER = -90;

    private final RequestSecurityContextHolder contextHolder;

    public RequestSecurityContextFilter(RequestSecurityContextHolder contextHolder) {
        this.contextHolder = contextHolder;
    }

    @Override
    public int getOrder() {
        return ORDER;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication instanceof JwtAuthenticationToken jwt) {
            RequestSecurityContext context = contextFor(request, jwt);
            for (String header : List.of(CHENILE_TENANT_HEADER, TENANT_HEADER)) {
                if (!relayedTenantMatches(context, request.getHeader(header))) {
                    response.sendError(HttpServletResponse.SC_FORBIDDEN,
                            "Tenant header " + header + " does not match the authenticated tenant");
                    return;
                }
            }
            contextHolder.set(context);
        }
        try {
            filterChain.doFilter(request, response);
        } finally {
            contextHolder.clear();
        }
    }

    private RequestSecurityContext contextFor(HttpServletRequest request, JwtAuthenticationToken jwt) {
        // not JwtClaimUtils.firstNonBlank: that returns "unknown" when nothing is relayed
        String chenileTenant = request.getHeader(CHENILE_TENANT_HEADER);
        String relayedTenant = chenileTenant != null && !chenileTenant.isBlank()
                ? chenileTenant : request.getHeader(TENANT_HEADER);
        String tenantId = JwtClaimUtils.firstNonBlank(
                IssuerTenantResolver.tenantFromJwt(jwt.getToken()), relayedTenant, "unknown");
        String userId = JwtClaimUtils.firstNonBlank(
                jwt.getToken().getClaimAsString("user_id"),
                jwt.getToken().getClaimAsString("preferred_username"),
                jwt.getToken().getClaimAsString("azp"),
                jwt.getToken().getSubject(),
                request.getHeader(USER_HEADER),
                "unknown");
        return new RequestSecurityContext(
                userId,
                tenantId,
                JwtClaimUtils.extractAcls(jwt),
                bearerToken(request.getHeader("Authorization")),
                request.getHeader(USER_HEADER),
                relayedTenant,
                JwtClaimUtils.splitHeaderValues(request.getHeader(ACLS_HEADER)));
    }

    private boolean relayedTenantMatches(RequestSecurityContext context, String relayedTenant) {
        try {
            TenantAccessPolicy.assertRelayMatchesTenant(new RequestSecurityContext(
                    context.userId(), context.tenantId(), context.acls(), context.bearerToken(),
                    context.headerUserId(), relayedTenant, context.headerAcls()));
            return true;
        } catch (AccessDeniedException e) {
            return false;
        }
    }

    private String bearerToken(String authorizationHeader) {
        if (authorizationHeader == null || !authorizationHeader.startsWith("Bearer ")) {
            return null;
        }
        return authorizationHeader.substring("Bearer ".length());
    }
}
