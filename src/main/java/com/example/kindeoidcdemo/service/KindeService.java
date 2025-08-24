package com.example.kindeoidcdemo.service;

import com.kinde.KindeClient;
import com.kinde.KindeClientBuilder;
import com.kinde.KindeClientSession;
import com.kinde.authorization.AuthorizationUrl;
import com.kinde.token.KindeTokens;
import com.kinde.user.UserInfo;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;

@Service
public class KindeService {

    private final KindeClient kindeClient;

    public KindeService(
        @Value("${KINDE_DOMAIN}") String domain,
        @Value("${KINDE_CLIENT_ID}") String clientId,
        @Value("${KINDE_CLIENT_SECRET}") String clientSecret,
        @Value("${KINDE_REDIRECT_URI}") String redirectUri,
        @Value("${KINDE_SCOPES}") String scopes
    ) {
        this.kindeClient = KindeClientBuilder.builder()
            .domain(domain)
            .clientId(clientId)
            .clientSecret(clientSecret)
            .redirectUri(redirectUri)
            .addScope(scopes)
            .build();
    }

    public String getLoginUrl() {
        KindeClientSession session = kindeClient.clientSession();
        AuthorizationUrl authorizationUrl = session.login();
        return authorizationUrl.getUrl().toString();
    }

    public String getLogoutUrl() throws Exception {
        KindeClientSession session = kindeClient.clientSession();
        AuthorizationUrl authorizationUrl = session.logout();
        return authorizationUrl.getUrl().toString();
    }

    public UserInfo handleCallback(String code, HttpServletRequest request) {
        HttpSession session = request.getSession();
        AuthorizationUrl authorizationUrl = (AuthorizationUrl) session.getAttribute("AuthorizationUrl");
        KindeClientSession clientSession = kindeClient.initClientSession(code, authorizationUrl);
        KindeTokens tokens = clientSession.retrieveTokens();
        return clientSession.retrieveUserInfo();
    }

    public List<String> getPermissions(KindeTokens tokens) {
        List<String> permissions = new ArrayList<>();
        permissions.addAll(tokens.getAccessToken().getPermissions());
        return permissions;
    }

    public Object getFeatureFlag(KindeTokens tokens, String key) {
        return tokens.getAccessToken().getClaim("feature_" + key);
    }

    public List<String> getRoles(KindeTokens tokens) {
        // Roles are typically stored in a custom claim, e.g., "roles"
        Object rolesClaim = tokens.getAccessToken().getClaim("roles");
        if (rolesClaim instanceof List) {
            return (List<String>) rolesClaim;
        }
        return new ArrayList<>();
    }

    public KindeTokens getTokens(String code, HttpServletRequest request) {
        HttpSession session = request.getSession();
        AuthorizationUrl authorizationUrl = (AuthorizationUrl) session.getAttribute("AuthorizationUrl");
        KindeClientSession clientSession = kindeClient.initClientSession(code, authorizationUrl);
        return clientSession.retrieveTokens();
    }

    public void storeAuthorizationUrl(HttpServletRequest request, AuthorizationUrl authorizationUrl) {
        HttpSession session = request.getSession();
        session.setAttribute("AuthorizationUrl", authorizationUrl);
    }
}