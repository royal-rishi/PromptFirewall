BEGIN;

CREATE TABLE alembic_version (
    version_num VARCHAR(32) NOT NULL, 
    CONSTRAINT alembic_version_pkc PRIMARY KEY (version_num)
);

-- Running upgrade  -> c5f2eb226b23

CREATE TABLE feature_flags (
    id VARCHAR(36) NOT NULL, 
    key VARCHAR(80) NOT NULL, 
    enabled BOOLEAN NOT NULL, 
    description TEXT NOT NULL, 
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    PRIMARY KEY (id), 
    UNIQUE (key)
);

CREATE TABLE organizations (
    id VARCHAR(36) NOT NULL, 
    name VARCHAR(200) NOT NULL, 
    slug VARCHAR(120) NOT NULL, 
    status VARCHAR(20) NOT NULL, 
    default_policy_id VARCHAR(36), 
    retention_days INTEGER NOT NULL, 
    created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    PRIMARY KEY (id), 
    CONSTRAINT ck_org_status CHECK (status IN ('active','suspended')), 
    CONSTRAINT ck_org_retention CHECK (retention_days >= 1 AND retention_days <= 3650), 
    FOREIGN KEY(default_policy_id) REFERENCES security_policies (id) ON DELETE SET NULL
);

CREATE UNIQUE INDEX ix_organizations_slug ON organizations (slug);

CREATE TABLE plans (
    id VARCHAR(36) NOT NULL, 
    code VARCHAR(40) NOT NULL, 
    name VARCHAR(100) NOT NULL, 
    monthly_scan_limit INTEGER NOT NULL, 
    monthly_gateway_limit INTEGER NOT NULL, 
    max_applications INTEGER NOT NULL, 
    max_members INTEGER NOT NULL, 
    created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    PRIMARY KEY (id), 
    UNIQUE (code)
);

CREATE TABLE profiles (
    id VARCHAR(36) NOT NULL, 
    email VARCHAR(320) NOT NULL, 
    full_name VARCHAR(200) NOT NULL, 
    password_hash VARCHAR(512) NOT NULL, 
    is_platform_admin BOOLEAN NOT NULL, 
    is_active BOOLEAN NOT NULL, 
    email_verified BOOLEAN NOT NULL, 
    reset_token_hash VARCHAR(128), 
    reset_token_expires_at TIMESTAMP WITH TIME ZONE, 
    created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    PRIMARY KEY (id)
);

CREATE UNIQUE INDEX ix_profiles_email ON profiles (email);

CREATE TABLE security_policies (
    id VARCHAR(36) NOT NULL, 
    organization_id VARCHAR(36) NOT NULL, 
    name VARCHAR(200) NOT NULL, 
    preset VARCHAR(30) NOT NULL, 
    current_version INTEGER NOT NULL, 
    created_by VARCHAR(36), 
    created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    PRIMARY KEY (id), 
    FOREIGN KEY(created_by) REFERENCES profiles (id), 
    FOREIGN KEY(organization_id) REFERENCES organizations (id) ON DELETE CASCADE
);

CREATE INDEX ix_security_policies_organization_id ON security_policies (organization_id);

CREATE TABLE administrative_audit_logs (
    id VARCHAR(36) NOT NULL, 
    actor_user_id VARCHAR(36), 
    organization_id VARCHAR(36), 
    action VARCHAR(80) NOT NULL, 
    target VARCHAR(200) NOT NULL, 
    detail TEXT NOT NULL, 
    created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    PRIMARY KEY (id), 
    FOREIGN KEY(actor_user_id) REFERENCES profiles (id), 
    FOREIGN KEY(organization_id) REFERENCES organizations (id) ON DELETE SET NULL
);

CREATE INDEX ix_administrative_audit_logs_created_at ON administrative_audit_logs (created_at);

CREATE INDEX ix_administrative_audit_logs_organization_id ON administrative_audit_logs (organization_id);

CREATE TABLE applications (
    id VARCHAR(36) NOT NULL, 
    organization_id VARCHAR(36) NOT NULL, 
    name VARCHAR(200) NOT NULL, 
    description TEXT NOT NULL, 
    app_type VARCHAR(60) NOT NULL, 
    environment VARCHAR(20) NOT NULL, 
    website VARCHAR(500) NOT NULL, 
    integration_mode VARCHAR(20) NOT NULL, 
    status VARCHAR(20) NOT NULL, 
    policy_id VARCHAR(36), 
    created_by VARCHAR(36), 
    created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    PRIMARY KEY (id), 
    CONSTRAINT ck_app_env CHECK (environment IN ('development','testing','production')), 
    CONSTRAINT ck_app_mode CHECK (integration_mode IN ('api','gateway')), 
    CONSTRAINT ck_app_status CHECK (status IN ('active','disabled','archived')), 
    FOREIGN KEY(created_by) REFERENCES profiles (id), 
    FOREIGN KEY(organization_id) REFERENCES organizations (id) ON DELETE CASCADE, 
    FOREIGN KEY(policy_id) REFERENCES security_policies (id) ON DELETE SET NULL
);

CREATE INDEX ix_app_org_status ON applications (organization_id, status);

CREATE INDEX ix_applications_organization_id ON applications (organization_id);

CREATE TABLE organization_invitations (
    id VARCHAR(36) NOT NULL, 
    organization_id VARCHAR(36) NOT NULL, 
    email VARCHAR(320) NOT NULL, 
    role VARCHAR(30) NOT NULL, 
    token_hash VARCHAR(128) NOT NULL, 
    status VARCHAR(20) NOT NULL, 
    invited_by VARCHAR(36), 
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    PRIMARY KEY (id), 
    CONSTRAINT ck_inv_status CHECK (status IN ('pending','accepted','revoked','expired')), 
    FOREIGN KEY(invited_by) REFERENCES profiles (id), 
    FOREIGN KEY(organization_id) REFERENCES organizations (id) ON DELETE CASCADE
);

CREATE INDEX ix_organization_invitations_email ON organization_invitations (email);

CREATE INDEX ix_organization_invitations_organization_id ON organization_invitations (organization_id);

CREATE TABLE organization_members (
    id VARCHAR(36) NOT NULL, 
    organization_id VARCHAR(36) NOT NULL, 
    user_id VARCHAR(36) NOT NULL, 
    role VARCHAR(30) NOT NULL, 
    can_manage_keys BOOLEAN NOT NULL, 
    created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    PRIMARY KEY (id), 
    CONSTRAINT ck_member_role CHECK (role IN ('owner','admin','developer','security_analyst','viewer')), 
    FOREIGN KEY(organization_id) REFERENCES organizations (id) ON DELETE CASCADE, 
    FOREIGN KEY(user_id) REFERENCES profiles (id) ON DELETE CASCADE, 
    CONSTRAINT uq_org_user UNIQUE (organization_id, user_id)
);

CREATE INDEX ix_organization_members_organization_id ON organization_members (organization_id);

CREATE INDEX ix_organization_members_user_id ON organization_members (user_id);

CREATE TABLE organization_subscriptions (
    id VARCHAR(36) NOT NULL, 
    organization_id VARCHAR(36) NOT NULL, 
    plan_id VARCHAR(36) NOT NULL, 
    status VARCHAR(20) NOT NULL, 
    started_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    PRIMARY KEY (id), 
    FOREIGN KEY(organization_id) REFERENCES organizations (id) ON DELETE CASCADE, 
    FOREIGN KEY(plan_id) REFERENCES plans (id), 
    UNIQUE (organization_id)
);

CREATE TABLE policy_versions (
    id VARCHAR(36) NOT NULL, 
    policy_id VARCHAR(36) NOT NULL, 
    version INTEGER NOT NULL, 
    config JSON NOT NULL, 
    note TEXT NOT NULL, 
    created_by VARCHAR(36), 
    created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    PRIMARY KEY (id), 
    FOREIGN KEY(created_by) REFERENCES profiles (id), 
    FOREIGN KEY(policy_id) REFERENCES security_policies (id) ON DELETE CASCADE, 
    CONSTRAINT uq_policy_version UNIQUE (policy_id, version)
);

CREATE INDEX ix_policy_versions_policy_id ON policy_versions (policy_id);

CREATE TABLE provider_configurations (
    id VARCHAR(36) NOT NULL, 
    organization_id VARCHAR(36) NOT NULL, 
    provider VARCHAR(40) NOT NULL, 
    model VARCHAR(200) NOT NULL, 
    credential_encrypted TEXT NOT NULL, 
    enabled BOOLEAN NOT NULL, 
    created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    PRIMARY KEY (id), 
    FOREIGN KEY(organization_id) REFERENCES organizations (id) ON DELETE CASCADE
);

CREATE INDEX ix_provider_configurations_organization_id ON provider_configurations (organization_id);

CREATE TABLE api_keys (
    id VARCHAR(36) NOT NULL, 
    organization_id VARCHAR(36) NOT NULL, 
    application_id VARCHAR(36) NOT NULL, 
    name VARCHAR(200) NOT NULL, 
    prefix VARCHAR(40) NOT NULL, 
    key_hash VARCHAR(128) NOT NULL, 
    scopes JSON NOT NULL, 
    status VARCHAR(20) NOT NULL, 
    expires_at TIMESTAMP WITH TIME ZONE, 
    last_used_at TIMESTAMP WITH TIME ZONE, 
    created_by VARCHAR(36), 
    created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    revoked_at TIMESTAMP WITH TIME ZONE, 
    PRIMARY KEY (id), 
    CONSTRAINT ck_key_status CHECK (status IN ('active','revoked')), 
    FOREIGN KEY(application_id) REFERENCES applications (id) ON DELETE CASCADE, 
    FOREIGN KEY(created_by) REFERENCES profiles (id), 
    FOREIGN KEY(organization_id) REFERENCES organizations (id) ON DELETE CASCADE
);

CREATE INDEX ix_api_keys_application_id ON api_keys (application_id);

CREATE INDEX ix_api_keys_organization_id ON api_keys (organization_id);

CREATE INDEX ix_api_keys_prefix ON api_keys (prefix);

CREATE TABLE security_events (
    id VARCHAR(36) NOT NULL, 
    organization_id VARCHAR(36) NOT NULL, 
    application_id VARCHAR(36), 
    api_key_id VARCHAR(36), 
    direction VARCHAR(20) NOT NULL, 
    score INTEGER NOT NULL, 
    severity VARCHAR(20) NOT NULL, 
    action VARCHAR(20) NOT NULL, 
    categories JSON NOT NULL, 
    finding_count INTEGER NOT NULL, 
    sensitive_count INTEGER NOT NULL, 
    policy_version INTEGER, 
    processing_ms FLOAT, 
    source VARCHAR(30) NOT NULL, 
    created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    PRIMARY KEY (id), 
    CONSTRAINT ck_event_action CHECK (action IN ('allow','mask','flag','hold','block')), 
    CONSTRAINT ck_event_score CHECK (score >= 0 AND score <= 100), 
    FOREIGN KEY(api_key_id) REFERENCES api_keys (id) ON DELETE SET NULL, 
    FOREIGN KEY(application_id) REFERENCES applications (id) ON DELETE SET NULL, 
    FOREIGN KEY(organization_id) REFERENCES organizations (id) ON DELETE CASCADE
);

CREATE INDEX ix_event_org_action ON security_events (organization_id, action);

CREATE INDEX ix_event_org_time ON security_events (organization_id, created_at);

CREATE INDEX ix_security_events_application_id ON security_events (application_id);

CREATE INDEX ix_security_events_created_at ON security_events (created_at);

CREATE INDEX ix_security_events_organization_id ON security_events (organization_id);

CREATE TABLE usage_records (
    id VARCHAR(36) NOT NULL, 
    organization_id VARCHAR(36) NOT NULL, 
    application_id VARCHAR(36), 
    api_key_id VARCHAR(36), 
    kind VARCHAR(30) NOT NULL, 
    status_code INTEGER NOT NULL, 
    created_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    PRIMARY KEY (id), 
    FOREIGN KEY(api_key_id) REFERENCES api_keys (id) ON DELETE SET NULL, 
    FOREIGN KEY(application_id) REFERENCES applications (id) ON DELETE SET NULL, 
    FOREIGN KEY(organization_id) REFERENCES organizations (id) ON DELETE CASCADE
);

CREATE INDEX ix_usage_org_time ON usage_records (organization_id, created_at);

CREATE INDEX ix_usage_records_application_id ON usage_records (application_id);

CREATE INDEX ix_usage_records_created_at ON usage_records (created_at);

CREATE INDEX ix_usage_records_organization_id ON usage_records (organization_id);

CREATE TABLE event_findings (
    id VARCHAR(36) NOT NULL, 
    event_id VARCHAR(36) NOT NULL, 
    rule_id VARCHAR(40) NOT NULL, 
    category VARCHAR(80) NOT NULL, 
    weight INTEGER NOT NULL, 
    severity VARCHAR(20) NOT NULL, 
    PRIMARY KEY (id), 
    FOREIGN KEY(event_id) REFERENCES security_events (id) ON DELETE CASCADE
);

CREATE INDEX ix_event_findings_event_id ON event_findings (event_id);

INSERT INTO alembic_version (version_num) VALUES ('c5f2eb226b23') RETURNING alembic_version.version_num;

COMMIT;

