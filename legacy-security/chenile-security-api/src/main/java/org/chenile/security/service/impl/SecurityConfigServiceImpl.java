package org.chenile.security.service.impl;

import org.chenile.core.context.ChenileExchange;
import org.chenile.core.polymorph.ChenilePolymorphVariant;
import org.chenile.security.model.AuthoritiesSupplier;
import org.chenile.security.model.SecurityConfig;
import org.chenile.security.service.SecurityConfigService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;

import java.util.function.Function;

/**
 * Computes the authorities that guard an operation, in this order:
 * <ol>
 *   <li>the authorities of the request's polymorph variant ({@link ChenileExchange#getPolymorphVariant()}), when
 *   the variant lists any. The variant is resolved in the typing step, which runs before the security
 *   interceptor;</li>
 *   <li>the {@link SecurityConfig#authorities()} of the operation;</li>
 *   <li>the {@link SecurityConfig#authoritiesSupplier()} of the operation.</li>
 * </ol>
 * An operation without {@link SecurityConfig} is not guarded.
 */
public class SecurityConfigServiceImpl implements SecurityConfigService {
    @Autowired
    ApplicationContext applicationContext;
    public String[] getGuardingAuthorities(ChenileExchange exchange){
        SecurityConfig config = getSecurityConfig(exchange);
        if (config == null) return null;
        ChenilePolymorphVariant variant = exchange.getPolymorphVariant();
        if (variant != null && !variant.authorities().isEmpty()) {
            return variant.authorities().toArray(String[]::new);
        }
        if (config.authorities().length != 0){
            return config.authorities();
        }
        if (!config.authoritiesSupplier().isEmpty()){
            Object supplier = applicationContext.getBean(config.authoritiesSupplier());
            return executeAuthoritiesSupplier(supplier,exchange);
        }
        return null;
    }
    /**
     *
     * @param obj The object
     * @param exchange the exchange
     * @return the authorities if available
     */
    @SuppressWarnings("unchecked")
    private String[] executeAuthoritiesSupplier(Object obj, ChenileExchange exchange){
        String[] auths = null;
        if (obj instanceof AuthoritiesSupplier as){
            auths = as.getAuthorities(exchange);
        }
        if (obj instanceof Function<?,?> f1){
            Function<ChenileExchange,String[]> f2 = (Function<ChenileExchange,String[]>)f1;
            auths = f2.apply(exchange);
        }
        return auths;
    }

    private SecurityConfig getSecurityConfig(ChenileExchange exchange){
        return exchange.getExtensionByAnnotation(SecurityConfig.class);
    }
}
