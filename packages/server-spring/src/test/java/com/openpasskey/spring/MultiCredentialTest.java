package com.openpasskey.spring;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

import java.util.List;
import java.util.Map;

class MultiCredentialTest {

    private PasskeyProperties props(boolean allowMultiple) {
        var p = new PasskeyProperties();
        p.setRpId("example.com");
        p.setRpDisplayName("Example");
        p.setOrigin("https://example.com");
        p.setAllowMultipleCredentials(allowMultiple);
        return p;
    }

    private Stores.StoredCredential fakeCred(String userId, int credId) {
        return new Stores.StoredCredential(new byte[]{(byte) credId}, new byte[]{0}, 0, userId, null, false);
    }

    @Test void beginRegistration_rejects409_whenUserHasCredentials() {
        var credStore = new Stores.MemoryCredentialStore();
        credStore.store(fakeCred("user-1", 1));
        var service = new PasskeyService(props(false), new Stores.MemoryChallengeStore(), credStore);

        var ex = assertThrows(Stores.PasskeyException.class, () ->
            service.beginRegistration("user-1", "alice")
        );
        assertEquals(409, ex.getStatusCode());
        assertTrue(ex.getMessage().contains("user already registered"));
    }

    @Test void beginRegistration_succeeds_withAllowMultipleCredentials() throws Stores.PasskeyException {
        var credStore = new Stores.MemoryCredentialStore();
        credStore.store(fakeCred("user-1", 1));
        var service = new PasskeyService(props(true), new Stores.MemoryChallengeStore(), credStore);

        Map<String, Object> resp = service.beginRegistration("user-1", "alice");
        assertNotNull(resp.get("challenge"));
    }

    @SuppressWarnings("unchecked")
    @Test void beginRegistration_includesExcludeCredentials_whenExistingCredentials() throws Stores.PasskeyException {
        var credStore = new Stores.MemoryCredentialStore();
        credStore.store(fakeCred("user-1", 1));
        credStore.store(fakeCred("user-1", 2));
        var service = new PasskeyService(props(true), new Stores.MemoryChallengeStore(), credStore);

        Map<String, Object> resp = service.beginRegistration("user-1", "alice");
        var excludeList = (List<Map<String, Object>>) resp.get("excludeCredentials");
        assertNotNull(excludeList);
        assertEquals(2, excludeList.size());
        assertEquals("public-key", excludeList.get(0).get("type"));
        assertEquals("public-key", excludeList.get(1).get("type"));
    }

    @SuppressWarnings("unchecked")
    @Test void beginRegistration_offersStandardPqAlgorithmsBeforeClassicalFallback() throws Stores.PasskeyException {
        var service = new PasskeyService(props(false), new Stores.MemoryChallengeStore(), new Stores.MemoryCredentialStore());
        var response = service.beginRegistration("new-user", "bob");
        var parameters = (List<Map<String, Object>>) response.get("pubKeyCredParams");
        assertEquals(List.of(-65538, -50, -35, -257, -7), parameters.stream().map(p -> p.get("alg")).toList());
        assertTrue(parameters.stream().allMatch(p -> "public-key".equals(p.get("type"))));
    }

    @Test void beginRegistration_noExcludeCredentials_forNewUser() throws Stores.PasskeyException {
        var service = new PasskeyService(props(false), new Stores.MemoryChallengeStore(), new Stores.MemoryCredentialStore());

        Map<String, Object> resp = service.beginRegistration("new-user", "bob");
        assertNull(resp.get("excludeCredentials"));
    }

    @SuppressWarnings("unchecked")
    @Test void experimentalSlhPolicy_isServerOwned_forBothCeremonies() throws Exception {
        var mapper = new com.fasterxml.jackson.databind.ObjectMapper();
        var directory = java.nio.file.Path.of("../../spec/vectors");
        var registration = mapper.readTree(directory.resolve("slhdsa128s_registration.json").toFile()).get("vectors").get(0).get("input");
        var authentication = mapper.readTree(directory.resolve("slhdsa128s_authentication.json").toFile()).get("vectors").get(0).get("input");
        for (boolean enabled : new boolean[]{false, true}) {
            var properties = props(false); properties.setExperimentalSlhDsa(enabled);
            var challenges = new Stores.MemoryChallengeStore();
            var credentials = new Stores.MemoryCredentialStore();
            var service = new PasskeyService(properties, challenges, credentials);
            var options = service.beginRegistration("owner", "reader");
            var algorithms = (List<Map<String,Object>>) options.get("pubKeyCredParams");
            assertEquals(enabled ? List.of(-65538, -50,-65537,-35,-257,-7) : List.of(-65538, -50,-35,-257,-7), algorithms.stream().map(p -> p.get("alg")).toList());
            Map<String,Object> credential = mapper.convertValue(registration.get("credential"), Map.class);
            credential.put("experimentalSlhDsa", true);
            ((Map<String,Object>)credential.get("response")).put("experimentalSlhDsa", true);
            challenges.store("owner", mapper.writeValueAsString(Map.of("challenge",registration.get("expectedChallenge").asText(),"prfSalt","AA")),300);
            if (enabled) assertEquals(true, service.finishRegistration("owner",credential,false).get("registered"));
            else assertThrows(com.openpasskey.core.WebAuthnException.class, () -> service.finishRegistration("owner",credential,false));
            var decoder = java.util.Base64.getUrlDecoder();
            credentials.store(new Stores.StoredCredential(decoder.decode(authentication.get("credential").get("id").asText()), decoder.decode(authentication.get("storedPublicKeyCose").asText()), 0,"owner",null,false));
            challenges.store("owner",authentication.get("expectedChallenge").asText(),300);
            Map<String,Object> assertion = mapper.convertValue(authentication.get("credential"),Map.class);
            assertion.put("experimentalSlhDsa",true);
            if (enabled) assertEquals(true,service.finishAuthentication("owner",assertion).get("authenticated"));
            else assertThrows(com.openpasskey.core.WebAuthnException.class, () -> service.finishAuthentication("owner",assertion));
        }
    }
}
