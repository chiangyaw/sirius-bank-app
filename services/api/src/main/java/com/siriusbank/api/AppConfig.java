package com.siriusbank.api;

import org.postgresql.ds.PGSimpleDataSource;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcTemplate;

import javax.sql.DataSource;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Properties;

/**
 * Root application config: builds the JDBC DataSource from the external config
 * file {@code <catalina.base>/conf/sirius-bank.properties}.
 *
 * DELIBERATE WEAKNESS (MITRE T1552.001, credentials in files): every platform
 * installer writes that file with the scenario's randomized DB credentials in
 * plaintext, readable by the Tomcat service account. Once the attacker has RCE,
 * reading it is a one-line credential-access step. The path is the same on
 * container, Linux and Windows builds because Tomcat always sets catalina.base.
 * Loaded with java.io (not a file: URL) so Windows paths work unchanged.
 */
@Configuration
public class AppConfig {

    static Properties loadConfig() {
        String base = System.getProperty("catalina.base", ".");
        File file = new File(new File(base, "conf"), "sirius-bank.properties");
        Properties props = new Properties();
        try (InputStream in = new FileInputStream(file)) {
            props.load(in);
        } catch (IOException e) {
            throw new IllegalStateException("cannot read " + file.getAbsolutePath()
                    + " (written by the scenario installer)", e);
        }
        return props;
    }

    @Bean
    public DataSource dataSource() {
        Properties p = loadConfig();
        PGSimpleDataSource ds = new PGSimpleDataSource();
        ds.setUrl(p.getProperty("db.url"));
        ds.setUser(p.getProperty("db.username"));
        ds.setPassword(p.getProperty("db.password"));
        return ds;
    }

    @Bean
    public JdbcTemplate jdbcTemplate(DataSource dataSource) {
        return new JdbcTemplate(dataSource);
    }
}
