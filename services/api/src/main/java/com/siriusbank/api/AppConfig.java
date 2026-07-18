package com.siriusbank.api;

import org.postgresql.ds.PGSimpleDataSource;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.PropertySource;
import org.springframework.jdbc.core.JdbcTemplate;

import javax.sql.DataSource;

/**
 * Root application config: builds the JDBC DataSource from application.properties.
 *
 * DELIBERATE WEAKNESS: DB credentials live in application.properties (bundled in the
 * WAR) rather than a secret manager. Once the attacker has RCE, reading that file is a
 * one-line credential-access step (MITRE T1552.001).
 */
@Configuration
@PropertySource("classpath:application.properties")
public class AppConfig {

    @Value("${db.url}")      private String dbUrl;
    @Value("${db.username}") private String dbUsername;
    @Value("${db.password}") private String dbPassword;

    @Bean
    public DataSource dataSource() {
        PGSimpleDataSource ds = new PGSimpleDataSource();
        ds.setUrl(dbUrl);
        ds.setUser(dbUsername);
        ds.setPassword(dbPassword);
        return ds;
    }

    @Bean
    public JdbcTemplate jdbcTemplate(DataSource dataSource) {
        return new JdbcTemplate(dataSource);
    }
}
