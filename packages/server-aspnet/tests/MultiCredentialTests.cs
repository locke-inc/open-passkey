using OpenPasskey.AspNet;
using Xunit;

namespace OpenPasskey.AspNet.Tests;

public class MultiCredentialTests
{
    private static PasskeyConfig Config(bool allowMultiple = false) => new()
    {
        RpId = "example.com",
        RpDisplayName = "Example",
        Origin = "https://example.com",
        AllowMultipleCredentials = allowMultiple,
    };

    private static StoredCredential FakeCred(string userId, byte credId = 1) => new()
    {
        CredentialId = new byte[] { credId },
        PublicKeyCose = new byte[] { 0 },
        SignCount = 0,
        UserId = userId,
    };

    [Fact]
    public void BeginRegistration_Returns409_WhenUserHasCredentials()
    {
        var config = Config();
        config.CredentialStore.Store(FakeCred("user-1"));
        var service = new PasskeyService(config);

        var ex = Assert.Throws<PasskeyException>(() =>
            service.BeginRegistration("user-1", "alice"));
        Assert.Equal(409, ex.StatusCode);
        Assert.Contains("user already registered", ex.Message);
    }

    [Fact]
    public void BeginRegistration_Succeeds_WithAllowMultipleCredentials()
    {
        var config = Config(allowMultiple: true);
        config.CredentialStore.Store(FakeCred("user-1"));
        var service = new PasskeyService(config);

        var resp = service.BeginRegistration("user-1", "alice") as Dictionary<string, object>;
        Assert.NotNull(resp);
        Assert.True(resp!.ContainsKey("challenge"));
    }

    [Fact]
    public void BeginRegistration_IncludesExcludeCredentials_WhenExisting()
    {
        var config = Config(allowMultiple: true);
        config.CredentialStore.Store(FakeCred("user-1", 1));
        config.CredentialStore.Store(FakeCred("user-1", 2));
        var service = new PasskeyService(config);

        var resp = service.BeginRegistration("user-1", "alice") as Dictionary<string, object>;
        Assert.NotNull(resp);
        Assert.True(resp!.ContainsKey("excludeCredentials"));
        var excludeList = resp["excludeCredentials"] as object[];
        Assert.NotNull(excludeList);
        Assert.Equal(2, excludeList!.Length);
    }

    [Fact]
    public void BeginRegistration_OffersStandardPqAlgorithmsBeforeClassicalFallback()
    {
        var service = new PasskeyService(Config());
        var response = service.BeginRegistration("new-user", "bob");
        using var json = System.Text.Json.JsonDocument.Parse(System.Text.Json.JsonSerializer.Serialize(response));
        var parameters = json.RootElement.GetProperty("pubKeyCredParams").EnumerateArray().ToArray();
        Assert.Equal(new[] { -65538, -50, -35, -257, -7 }, parameters.Select(p => p.GetProperty("alg").GetInt32()));
        Assert.All(parameters, p => Assert.Equal("public-key", p.GetProperty("type").GetString()));
    }

    [Fact]
    public void BeginRegistration_NoExcludeCredentials_ForNewUser()
    {
        var config = Config();
        var service = new PasskeyService(config);

        var resp = service.BeginRegistration("new-user", "bob") as Dictionary<string, object>;
        Assert.NotNull(resp);
        Assert.False(resp!.ContainsKey("excludeCredentials"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ExperimentalSlhPolicy_IsServerOwned_ForBothCeremonies(bool enabled)
    {
        var directory=Path.GetFullPath(Path.Combine(AppContext.BaseDirectory,"..","..","..","..","..","..","spec","vectors"));
        using var registrationDocument=System.Text.Json.JsonDocument.Parse(File.ReadAllText(Path.Combine(directory,"slhdsa128s_registration.json")));
        using var authenticationDocument=System.Text.Json.JsonDocument.Parse(File.ReadAllText(Path.Combine(directory,"slhdsa128s_authentication.json")));
        var registration=registrationDocument.RootElement.GetProperty("vectors")[0].GetProperty("input");
        var authentication=authenticationDocument.RootElement.GetProperty("vectors")[0].GetProperty("input");
        var config=Config(); config.ExperimentalSlhDsa=enabled;
        var service=new PasskeyService(config);
        var options=System.Text.Json.JsonSerializer.SerializeToElement(service.BeginRegistration("owner","reader"));
        Assert.Equal(enabled ? new[]{-65538, -50,-65537,-35,-257,-7} : new[]{-65538, -50,-35,-257,-7},options.GetProperty("pubKeyCredParams").EnumerateArray().Select(p=>p.GetProperty("alg").GetInt32()));
        var node=System.Text.Json.Nodes.JsonNode.Parse(registration.GetProperty("credential").GetRawText())!.AsObject();
        node["experimentalSlhDsa"]=true;
        node["response"]!["experimentalSlhDsa"]=true;
        var credential=System.Text.Json.JsonSerializer.SerializeToElement(node);
        config.ChallengeStore.Store("owner",System.Text.Json.JsonSerializer.Serialize(new{challenge=registration.GetProperty("expectedChallenge").GetString(),prfSalt="AA"}),300);
        if(enabled) Assert.True((bool)((Dictionary<string,object>)service.FinishRegistration("owner",credential,false))["registered"]);
        else Assert.Throws<OpenPasskey.Core.WebAuthnException>(()=>service.FinishRegistration("owner",credential,false));
        byte[] Decode(string value)=>Convert.FromBase64String(value.Replace('-','+').Replace('_','/')+new string('=',(4-value.Length%4)%4));
        config.CredentialStore.Store(new StoredCredential{CredentialId=Decode(authentication.GetProperty("credential").GetProperty("id").GetString()!),PublicKeyCose=Decode(authentication.GetProperty("storedPublicKeyCose").GetString()!),SignCount=0,UserId="owner"});
        config.ChallengeStore.Store("owner",authentication.GetProperty("expectedChallenge").GetString()!,300);
        var assertionNode=System.Text.Json.Nodes.JsonNode.Parse(authentication.GetProperty("credential").GetRawText())!.AsObject();
        assertionNode["experimentalSlhDsa"]=true;
        var assertion=System.Text.Json.JsonSerializer.SerializeToElement(assertionNode);
        if(enabled) Assert.True((bool)((Dictionary<string,object>)service.FinishAuthentication("owner",assertion))["authenticated"]);
        else Assert.Throws<OpenPasskey.Core.WebAuthnException>(()=>service.FinishAuthentication("owner",assertion));
    }
}
