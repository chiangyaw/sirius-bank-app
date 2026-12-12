package com.siriusbank.api;

import org.springframework.context.annotation.ComponentScan;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.DefaultServletHandlerConfigurer;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * Spring MVC servlet-level config. Component-scans the controllers.
 * @EnableWebMvc + request-param data binding to POJOs is precisely the surface
 * that CVE-2022-22965 (Spring4Shell) abuses.
 *
 * Default-servlet handling lets Tomcat serve static files from the web root
 * (the bank UI on VM builds that have no nginx tier, plus dropped *.jsp files).
 */
@Configuration
@EnableWebMvc
@ComponentScan(basePackages = "com.siriusbank.api.web")
public class WebConfig implements WebMvcConfigurer {

    @Override
    public void configureDefaultServletHandling(DefaultServletHandlerConfigurer configurer) {
        configurer.enable();
    }
}
