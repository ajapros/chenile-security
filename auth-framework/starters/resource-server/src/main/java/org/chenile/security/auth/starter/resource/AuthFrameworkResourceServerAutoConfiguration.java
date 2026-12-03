package org.chenile.security.auth.framework.starter.resource;

import org.chenile.security.auth.framework.security.RequestSecurityContextHolder;
import org.chenile.security.auth.framework.security.ResourceServerAuthenticationManagerFactory;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@AutoConfiguration
public class AuthFrameworkResourceServerAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    RequestSecurityContextHolder requestSecurityContextHolder() {
        return new RequestSecurityContextHolder();
    }

    @Bean
    @ConditionalOnMissingBean
    ResourceServerAuthenticationManagerFactory resourceServerAuthenticationManagerFactory() {
        return new ResourceServerAuthenticationManagerFactory();
    }

    /**
     * Enforces that relayed tenant headers match the token's tenant, and fills the RequestSecurityContextHolder,
     * for every authenticated request of a servlet application.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    @ConditionalOnClass(name = "jakarta.servlet.Filter")
    static class ServletSecurityContextConfiguration {
        @Bean
        @ConditionalOnMissingBean
        // not "requestSecurityContextFilter": applications that copied the sample's filter use that bean name,
        // and a second bean of the same name fails startup
        RequestSecurityContextFilter chenileRequestSecurityContextFilter(RequestSecurityContextHolder contextHolder) {
            return new RequestSecurityContextFilter(contextHolder);
        }
    }
}
