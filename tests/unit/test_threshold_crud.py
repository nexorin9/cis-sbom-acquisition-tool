"""Unit tests for threshold config CRUD operations."""

import pytest

from src.db.database import get_engine, get_session_maker, init_database, drop_all_tables
from src.db.models.audit_log import AuditLogDB
from src.modules.m4_config_mgr.threshold_crud import ThresholdCRUD, ThresholdConfigStore


@pytest.fixture
def in_memory_engine():
    """Create an in-memory SQLite engine for testing."""
    engine = get_engine("sqlite:///:memory:")
    init_database(engine)
    yield engine
    drop_all_tables(engine)


@pytest.fixture
def session(in_memory_engine):
    """Create a database session for testing."""
    SessionLocal = get_session_maker(in_memory_engine)
    session = SessionLocal()
    yield session
    session.close()


class TestThresholdConfigStore:
    """Test in-memory config store."""

    def test_get_default_values(self):
        """Test that default values are loaded correctly."""
        result = ThresholdCRUD.get_thresholds()
        assert "cvss_critical_threshold" in result
        assert result["cvss_critical_threshold"]["default"] == 9.0
        assert result["cvss_high_threshold"]["default"] == 7.0
        assert result["alert_enabled"]["default"] is True

    def test_get_single_threshold(self):
        """Test getting a single threshold config."""
        info = ThresholdCRUD.get_threshold("cvss_critical_threshold")
        assert info is not None
        assert info["value"] == 9.0
        assert info["type"] == "float"
        assert info["min"] == 0.0
        assert info["max"] == 10.0

    def test_get_unknown_threshold_returns_none(self):
        """Test that unknown key returns None."""
        info = ThresholdCRUD.get_threshold("nonexistent_key")
        assert info is None


class TestThresholdCRUD:
    """Test CRUD operations with database session."""

    def test_update_threshold_float(self, session):
        """Test updating a float config item."""
        result = ThresholdCRUD.update_threshold(session, "cvss_critical_threshold", 8.5)
        assert result["value"] == 8.5
        assert ThresholdConfigStore.get("cvss_critical_threshold") == 8.5

    def test_update_threshold_out_of_range(self, session):
        """Test that out-of-range value raises ValueError."""
        with pytest.raises(ValueError, match="above maximum"):
            ThresholdCRUD.update_threshold(session, "cvss_critical_threshold", 15.0)

    def test_update_threshold_unknown_key(self, session):
        """Test that updating unknown key raises ValueError."""
        with pytest.raises(ValueError, match="Unknown config key"):
            ThresholdCRUD.update_threshold(session, "nonexistent_key",5.0)

    def test_update_threshold_bool(self, session):
        """Test updating a bool config item."""
        result = ThresholdCRUD.update_threshold(session, "alert_enabled", False)
        assert result["value"] is False
        assert ThresholdConfigStore.get("alert_enabled") is False

    def test_update_threshold_string(self, session):
        """Test updating a string config item."""
        result = ThresholdCRUD.update_threshold(
            session, "alert_webhook_url", "https://webhook.example.com/alert"
        )
        assert result["value"] == "https://webhook.example.com/alert"

    def test_reset_threshold(self, session):
        """Test resetting a config item to default."""
        ThresholdCRUD.update_threshold(session, "cvss_high_threshold", 8.0)
        result = ThresholdCRUD.reset_threshold(session, "cvss_high_threshold")
        assert result["value"] == 7.0

    def test_audit_log_written(self, session):
        """Test that config changes are written to audit log."""
        ThresholdCRUD.update_threshold(session, "cvss_critical_threshold", 8.0)
        logs = session.query(AuditLogDB).filter(
            AuditLogDB.action == "update_threshold",
            AuditLogDB.entity_id == "cvss_critical_threshold"
        ).all()
        assert len(logs) >= 1
        assert ThresholdConfigStore.get("cvss_critical_threshold") == 8.0


class TestConfigMetadata:
    """Test configuration item metadata."""

    def test_all_keys_have_metadata(self):
        """Test that all config keys have required metadata fields."""
        from src.modules.m4_config_mgr.threshold_crud import CONFIG_DEFINITIONS

        result = ThresholdCRUD.get_thresholds()
        for key in CONFIG_DEFINITIONS:
            assert key in result
            info = result[key]
            assert "value" in info
            assert "type" in info
            assert "default" in info
            assert "description" in info
            assert info["type"] in ("float", "int", "bool", "string")

    def test_business_impact_weights_exist(self):
        """Test that all business impact weight keys exist."""
        result = ThresholdCRUD.get_thresholds()
        assert "business_impact_weight_a" in result
        assert "business_impact_weight_b" in result
        assert "business_impact_weight_c" in result