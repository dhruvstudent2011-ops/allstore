-- ============================================================================
-- AllStore — Free Windows Software Directory
-- Supabase PostgreSQL Migration: 001_init.sql
--
-- Description: Initial schema for AllStore, a curated directory of legally
-- free Windows software and digital content.
--
-- Tables:
--   profiles, categories, file_entries, user_favorites, user_collections,
--   collection_items, update_alerts, download_logs, ingestion_logs, takedown_log
--
-- Security:
--   Row Level Security (RLS) enabled on every table.
--   Legal boundary trigger on file_entries.
--   Safe public RPC: record_download(p_entry_id UUID)
-- ============================================================================

-- ---------------------------------------------------------------------------
-- Extensions
-- ---------------------------------------------------------------------------
CREATE EXTENSION IF NOT EXISTS pgcrypto;   -- gen_random_uuid(), digest(), encode()

-- ---------------------------------------------------------------------------
-- 1. profiles (linked to Supabase auth.users)
-- ---------------------------------------------------------------------------
CREATE TABLE profiles (
    id UUID PRIMARY KEY REFERENCES auth.users(id),
    username TEXT UNIQUE,
    full_name TEXT,
    avatar_url TEXT,
    role TEXT NOT NULL DEFAULT 'user'
        CHECK (role IN ('user', 'moderator', 'admin')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Auto-create a profile row whenever a new user signs up via Supabase Auth.
CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
    INSERT INTO public.profiles (
        id,
        username,
        full_name,
        avatar_url,
        role,
        created_at,
        updated_at
    )
    VALUES (
        NEW.id,
        COALESCE(
            (NEW.raw_user_meta_data ->> 'username'),
            split_part(NEW.email, '@', 1)
        ),
        NEW.raw_user_meta_data ->> 'full_name',
        NEW.raw_user_meta_data ->> 'avatar_url',
        'user',
        NOW(),
        NOW()
    )
    ON CONFLICT (id) DO NOTHING;

    RETURN NEW;
END;
$$;

CREATE TRIGGER on_auth_user_created
AFTER INSERT ON auth.users
FOR EACH ROW
EXECUTE FUNCTION public.handle_new_user();

-- Helper: true when the current user is a moderator or administrator.
CREATE OR REPLACE FUNCTION public.is_moderator()
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
    RETURN EXISTS (
        SELECT 1
        FROM public.profiles
        WHERE id = auth.uid()
          AND role IN ('moderator', 'admin')
    );
END;
$$;

-- ---------------------------------------------------------------------------
-- 2. categories (pre-seeded with all 11 AllStore categories)
-- ---------------------------------------------------------------------------
CREATE TABLE categories (
    id SERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    slug TEXT UNIQUE NOT NULL,
    description TEXT,
    icon_name TEXT,
    sort_order INT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO categories (name, slug, description, icon_name, sort_order) VALUES
    ('Applications',            'applications',            'Productivity, media, security, utilities, development tools',                      'code',        1),
    ('Games',                   'games',                   'Open-source games, free indie games, freeware games',                                'gamepad',     2),
    ('Drivers & Firmware',      'drivers-firmware',        'GPU, chipset, BIOS, printer, peripheral firmware (official links only)',            'cpu',         3),
    ('Fonts',                   'fonts',                   'UI, monospace, icon, symbol fonts (open license / public domain)',                  'type',        4),
    ('Media Assets',            'media-assets',            'Icons, sound effects, music, wallpapers, textures, 3D models',                        'image',       5),
    ('Documents',               'documents',               'Manuals, ebooks, whitepapers, technical docs',                                      'file-text',   6),
    ('Scripts & Automation',    'scripts-automation',      'PowerShell, batch, Python, AutoHotkey, shell scripts',                               'terminal',    7),
    ('Plugins & Extensions',    'plugins-extensions',      'VS Code, Chrome/Firefox extensions, OBS, Blender, Adobe free plugins',             'puzzle',      8),
    ('Themes & Visuals',        'themes-visuals',          'Windows visual styles, icon packs, cursor schemes, wallpapers',                      'palette',     9),
    ('System Images',           'system-images',           'WSL distros, recovery ISOs, VM appliances, bootable USB images',                     'hard-drive', 10),
    ('Runtimes & SDKs',         'runtimes-sdks',           '.NET, Java JDK, Python, Node.js, Visual C++ redistributables',                       'layers',     11);

-- ---------------------------------------------------------------------------
-- 3. file_entries
-- ---------------------------------------------------------------------------
CREATE TABLE file_entries (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    developer TEXT NOT NULL,
    developer_url TEXT,
    version TEXT,
    release_date TIMESTAMPTZ,
    category_id INT REFERENCES categories(id),
    subcategory TEXT,
    license_type TEXT NOT NULL,
    spdx_id TEXT,
    is_redistributable BOOLEAN NOT NULL DEFAULT FALSE,
    file_format TEXT,
    architecture TEXT[],            -- e.g. ['x64', 'x86', 'ARM64', 'AnyCPU']
    windows_versions TEXT[],        -- e.g. ['10', '11', 'Server']
    size_bytes BIGINT,
    official_download_url TEXT NOT NULL,
    mirror_download_url TEXT,       -- only when is_redistributable = TRUE
    sha256_hash TEXT,
    is_portable BOOLEAN NOT NULL DEFAULT FALSE,
    requires_admin BOOLEAN NOT NULL DEFAULT FALSE,
    silent_install_switches TEXT,
    description_md TEXT,
    short_description TEXT,
    screenshots TEXT[],             -- URLs
    icon_url TEXT,
    source_type TEXT,               -- github, official_site, itch_io, user_submission, rss
    source_id TEXT,                 -- source-specific identifier
    source_url TEXT,
    github_repo_full_name TEXT,     -- owner/repo
    github_stars INT,
    github_forks INT,
    github_watchers INT,
    github_topics TEXT[],
    latest_release_tag TEXT,
    windows_asset_name TEXT,
    windows_asset_url TEXT,
    windows_asset_size BIGINT,
    ci_has_windows BOOLEAN NOT NULL DEFAULT FALSE,
    is_github_top1000 BOOLEAN NOT NULL DEFAULT FALSE,
    trending_period TEXT,           -- all_time, last_30_days, last_7_days
    malware_scan_status TEXT,       -- clean, suspicious, detected, pending
    virustotal_scan_id TEXT,
    download_count BIGINT NOT NULL DEFAULT 0,
    moderation_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (moderation_status IN ('pending', 'approved', 'rejected', 'flagged')),
    moderation_notes TEXT,
    submitted_by UUID REFERENCES profiles(id),

    -- Stored generated full-text search vector.
    search_vector TSVECTOR
        GENERATED ALWAYS AS (
            to_tsvector(
                'english',
                COALESCE(name, '') || ' ' ||
                COALESCE(developer, '') || ' ' ||
                COALESCE(short_description, '') || ' ' ||
                COALESCE(description_md, '') || ' ' ||
                COALESCE(license_type, '') || ' ' ||
                COALESCE(file_format, '') || ' ' ||
                COALESCE(subcategory, '')
            )
        ) STORED,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT file_entries_source_type_source_id_key UNIQUE (source_type, source_id)
);

-- Performance indexes.
CREATE INDEX idx_file_entries_category_id ON file_entries(category_id);
CREATE INDEX idx_file_entries_license_type ON file_entries(license_type);
CREATE INDEX idx_file_entries_moderation_status ON file_entries(moderation_status);
CREATE INDEX idx_file_entries_source_type_source_id ON file_entries(source_type, source_id);
CREATE INDEX idx_file_entries_submitted_by ON file_entries(submitted_by);
CREATE INDEX idx_file_entries_updated_at ON file_entries(updated_at DESC);
-- GIN index on the stored generated tsvector search column.
CREATE INDEX idx_file_entries_search ON file_entries USING GIN(search_vector);

-- ---------------------------------------------------------------------------
-- Legal boundary trigger on file_entries
--   1. Reject mirror_download_url unless is_redistributable = TRUE
--   2. Reject approving entries with a prohibited license_type
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.enforce_file_entry_legal_boundary()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
    prohibited_license BOOLEAN;
BEGIN
    -- Boundary 1: a mirror URL is only legal when redistribution is permitted.
    IF NEW.mirror_download_url IS NOT NULL
       AND NEW.is_redistributable = FALSE THEN
        RAISE EXCEPTION
            'Legal boundary violation: mirror_download_url may only be set when is_redistributable is TRUE.';
    END IF;

    -- Boundary 2: never allow an entry with a prohibited license to become approved.
    prohibited_license := NEW.license_type IN (
        'NOASSERTION', 'Proprietary', 'All Rights Reserved', 'Unknown', 'Cracked'
    );

    IF NEW.moderation_status = 'approved'
       AND prohibited_license
       AND (
           TG_OP = 'INSERT'
           OR (TG_OP = 'UPDATE' AND OLD.moderation_status IS DISTINCT FROM 'approved')
       ) THEN
        RAISE EXCEPTION
            'Legal boundary violation: entry with license_type "%" cannot be approved.', NEW.license_type;
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_file_entries_legal_boundary
BEFORE INSERT OR UPDATE ON file_entries
FOR EACH ROW
EXECUTE FUNCTION public.enforce_file_entry_legal_boundary();

-- ---------------------------------------------------------------------------
-- 4. user_favorites
-- ---------------------------------------------------------------------------
CREATE TABLE user_favorites (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    file_entry_id UUID NOT NULL REFERENCES file_entries(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (user_id, file_entry_id)
);

-- ---------------------------------------------------------------------------
-- 5. user_collections
-- ---------------------------------------------------------------------------
CREATE TABLE user_collections (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    is_public BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ---------------------------------------------------------------------------
-- 6. collection_items
-- ---------------------------------------------------------------------------
CREATE TABLE collection_items (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    collection_id UUID NOT NULL REFERENCES user_collections(id) ON DELETE CASCADE,
    file_entry_id UUID NOT NULL REFERENCES file_entries(id) ON DELETE CASCADE,
    added_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ---------------------------------------------------------------------------
-- 7. update_alerts
-- ---------------------------------------------------------------------------
CREATE TABLE update_alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    category_id INT NOT NULL REFERENCES categories(id) ON DELETE CASCADE,
    email_verified BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ---------------------------------------------------------------------------
-- 8. download_logs (stores ip_hash only — never raw IP)
-- ---------------------------------------------------------------------------
CREATE TABLE download_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    file_entry_id UUID NOT NULL REFERENCES file_entries(id) ON DELETE CASCADE,
    user_id UUID REFERENCES profiles(id) ON DELETE SET NULL,   -- nullable (anonymous)
    ip_hash TEXT NOT NULL,                                      -- SHA-256 of client IP, never raw IP
    user_agent TEXT,
    referrer TEXT,
    downloaded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_download_logs_file_entry_id ON download_logs(file_entry_id);
CREATE INDEX idx_download_logs_downloaded_at ON download_logs(downloaded_at DESC);

-- ---------------------------------------------------------------------------
-- 9. ingestion_logs
-- ---------------------------------------------------------------------------
CREATE TABLE ingestion_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source TEXT NOT NULL,                -- github_api, rss, itch_io, manual
    repos_scanned INT NOT NULL DEFAULT 0,
    new_entries INT NOT NULL DEFAULT 0,
    updated_entries INT NOT NULL DEFAULT 0,
    errors TEXT[],
    ran_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_ingestion_logs_ran_at ON ingestion_logs(ran_at DESC);

-- ---------------------------------------------------------------------------
-- 10. takedown_log (public DMCA / takedown record)
-- ---------------------------------------------------------------------------
CREATE TABLE takedown_log (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    file_entry_id UUID REFERENCES file_entries(id) ON DELETE SET NULL,
    reason TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    resolved_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    action_taken TEXT NOT NULL           -- removed, link_only, counter_notice
);

CREATE INDEX idx_takedown_log_resolved_at ON takedown_log(resolved_at DESC);

-- ============================================================================
-- Row Level Security (RLS)
-- ============================================================================

-- Enable RLS on every table.
ALTER TABLE profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE categories ENABLE ROW LEVEL SECURITY;
ALTER TABLE file_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_favorites ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_collections ENABLE ROW LEVEL SECURITY;
ALTER TABLE collection_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE update_alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE download_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE ingestion_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE takedown_log ENABLE ROW LEVEL SECURITY;

-- ---------------------------------------------------------------------------
-- profiles
-- ---------------------------------------------------------------------------
CREATE POLICY profiles_public_read ON profiles
    FOR SELECT USING (true);

CREATE POLICY profiles_own_write ON profiles
    FOR ALL USING (auth.uid() = id)
    WITH CHECK (auth.uid() = id);

-- ---------------------------------------------------------------------------
-- categories
-- ---------------------------------------------------------------------------
CREATE POLICY categories_public_read ON categories
    FOR SELECT USING (true);

CREATE POLICY categories_moderator_manage ON categories
    FOR ALL USING (public.is_moderator())
    WITH CHECK (public.is_moderator());

-- ---------------------------------------------------------------------------
-- file_entries
-- ---------------------------------------------------------------------------
CREATE POLICY file_entries_public_read_approved ON file_entries
    FOR SELECT USING (moderation_status = 'approved' OR public.is_moderator());

CREATE POLICY file_entries_authenticated_insert_pending ON file_entries
    FOR INSERT
    WITH CHECK (
        auth.uid() IS NOT NULL
        AND (moderation_status = 'pending' OR public.is_moderator())
    );

CREATE POLICY file_entries_moderator_manage ON file_entries
    FOR UPDATE USING (public.is_moderator())
    WITH CHECK (public.is_moderator());

CREATE POLICY file_entries_moderator_delete ON file_entries
    FOR DELETE USING (public.is_moderator());

-- ---------------------------------------------------------------------------
-- user_favorites
-- ---------------------------------------------------------------------------
CREATE POLICY user_favorites_own_all ON user_favorites
    FOR ALL USING (auth.uid() = user_id)
    WITH CHECK (auth.uid() = user_id);

-- ---------------------------------------------------------------------------
-- user_collections
-- ---------------------------------------------------------------------------
CREATE POLICY user_collections_own_all ON user_collections
    FOR ALL USING (auth.uid() = user_id)
    WITH CHECK (auth.uid() = user_id);

-- ---------------------------------------------------------------------------
-- collection_items (scoped to ownership of the parent collection)
-- ---------------------------------------------------------------------------
CREATE POLICY collection_items_own_all ON collection_items
    FOR ALL USING (
        EXISTS (
            SELECT 1
            FROM user_collections uc
            WHERE uc.id = collection_items.collection_id
              AND uc.user_id = auth.uid()
        )
    )
    WITH CHECK (
        EXISTS (
            SELECT 1
            FROM user_collections uc
            WHERE uc.id = collection_items.collection_id
              AND uc.user_id = auth.uid()
        )
    );

-- ---------------------------------------------------------------------------
-- update_alerts
-- ---------------------------------------------------------------------------
CREATE POLICY update_alerts_own_all ON update_alerts
    FOR ALL USING (auth.uid() = user_id)
    WITH CHECK (auth.uid() = user_id);

-- ---------------------------------------------------------------------------
-- download_logs
-- ---------------------------------------------------------------------------
CREATE POLICY download_logs_moderator_read ON download_logs
    FOR SELECT USING (public.is_moderator());

-- ---------------------------------------------------------------------------
-- ingestion_logs
-- ---------------------------------------------------------------------------
CREATE POLICY ingestion_logs_moderator_manage ON ingestion_logs
    FOR ALL USING (public.is_moderator())
    WITH CHECK (public.is_moderator());

-- ---------------------------------------------------------------------------
-- takedown_log
-- ---------------------------------------------------------------------------
CREATE POLICY takedown_log_public_read ON takedown_log
    FOR SELECT USING (true);

CREATE POLICY takedown_log_moderator_manage ON takedown_log
    FOR ALL USING (public.is_moderator())
    WITH CHECK (public.is_moderator());

-- ============================================================================
-- Safe public RPC: record_download(p_entry_id UUID)
--
-- Increments download_count, logs a row in download_logs (ip_hash only),
-- and returns official_download_url for approved entries only.
-- ============================================================================
CREATE OR REPLACE FUNCTION public.record_download(p_entry_id UUID)
RETURNS TEXT
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
    v_moderation_status TEXT;
    v_official_url TEXT;
    v_ip_hash TEXT;
BEGIN
    -- Look up the target entry.
    SELECT moderation_status, official_download_url
      INTO v_moderation_status, v_official_url
      FROM file_entries
     WHERE id = p_entry_id;

    IF NOT FOUND THEN
        RETURN NULL;
    END IF;

    -- Only approved entries may be downloaded.
    IF v_moderation_status <> 'approved' THEN
        RETURN NULL;
    END IF;

    -- Hash the client IP address — never store a raw IP.
    SELECT encode(digest(COALESCE(inet_client_addr(), '0.0.0.0')::text, 'sha256'), 'hex')
      INTO v_ip_hash;

    -- Increment the download counter.
    UPDATE file_entries
       SET download_count = COALESCE(download_count, 0) + 1,
           updated_at = NOW()
     WHERE id = p_entry_id;

    -- Record the download (anonymous when auth.uid() is NULL).
    INSERT INTO download_logs (
        file_entry_id,
        user_id,
        ip_hash,
        downloaded_at
    )
    VALUES (
        p_entry_id,
        auth.uid(),
        v_ip_hash,
        NOW()
    );

    RETURN v_official_url;
END;
$$;
