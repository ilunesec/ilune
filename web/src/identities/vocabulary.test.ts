import { describe, expect, it } from "vitest";

import { integrationOfKind, kindInSentence } from "@/identities/vocabulary";

describe("integrationOfKind", () => {
  it("reads the integration from the kind's prefix", () => {
    expect(integrationOfKind("entra.service_principal")).toBe("entra");
    expect(integrationOfKind("aws.secrets_manager_secret")).toBe("aws");
  });

  it("maps a prefix that is not the integration's ID", () => {
    expect(integrationOfKind("delinea.application_account")).toBe("delinea_secret_server");
  });

  it("keeps an unknown or empty kind as it is", () => {
    expect(integrationOfKind("something")).toBe("something");
    expect(integrationOfKind("")).toBe("");
  });
});

describe("kindInSentence", () => {
  it("lowers a plain name but keeps a product name's capitals", () => {
    expect(kindInSentence("entra.application")).toBe("app registration");
    expect(kindInSentence("azure.key_vault_secret")).toBe("Key Vault secret");
  });

  it("keeps a kind it has no name for as written", () => {
    expect(kindInSentence("aws.SecretsManager")).toBe("aws.SecretsManager");
  });
});
