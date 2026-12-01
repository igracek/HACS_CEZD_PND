"""Statistics manager for importing CEZ PND data into Home Assistant Recorder."""
import asyncio
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from functools import partial
import logging
from typing import Any, Dict, List, Optional

from homeassistant.components.recorder.models import (
    StatisticData,
    StatisticMetaData,
    StatisticMeanType,
)
try:
    from homeassistant.const import UnitOfEnergy
    UOM_KWH = UnitOfEnergy.KILO_WATT_HOUR
except (ImportError, AttributeError):
    UOM_KWH = "kWh"

from .client import (
    PndStatisticsError,
    PndStatisticsMonotonicityError,
    PndStatisticsQueryError,
)
from .const import (
    DOMAIN,
    STATISTIC_CONSUMPTION,
    STATISTIC_CONSUMPTION_VT,
    STATISTIC_CONSUMPTION_NT,
    STATISTIC_COST_NT,
    STATISTIC_COST_TOTAL,
    STATISTIC_COST_VT,
    STATISTIC_PREFIX,
    STATISTIC_PRODUCTION,
    STATISTIC_PRODUCTION_COST,
    mask_ean,
)
from .models import IntervalRecord, ParsedPndData
from .pricing import price_period_for

_LOGGER = logging.getLogger(__name__)

__all__ = [
    "PndStatisticsManager",
    "PndStatisticsError",
    "PndStatisticsQueryError",
    "PndStatisticsMonotonicityError",
]

REQUIRED_INTERVALS_PER_HOUR = 4


@dataclass(frozen=True)
class _CostQuarter:
    """Internal quarter used to import an already aggregated hourly cost."""

    start_time: datetime
    cost: float


def _normalize_datetime(dt_val: Any) -> datetime:
    """Normalize datetime or timestamp to UTC-aware datetime."""
    if isinstance(dt_val, (int, float)):
        return datetime.fromtimestamp(dt_val, tz=timezone.utc)
    if isinstance(dt_val, datetime):
        if dt_val.tzinfo is None:
            try:
                import homeassistant.util.dt as dt_util
                return dt_util.as_utc(dt_val)
            except Exception:
                return dt_val.replace(tzinfo=timezone.utc)
        return dt_val.astimezone(timezone.utc)
    raise ValueError(f"Invalid datetime value: {dt_val!r}")


class PndStatisticsManager:
    """Manages long-term external statistics for CEZ PND in HA Recorder."""

    def __init__(
        self,
        hass: Any,
        ean: str,
        *,
        price_schedule: Optional[List[Dict[str, str]]] = None,
    ) -> None:
        """Initialize statistics manager for a given EAN."""
        self.hass = hass
        self.ean = ean
        self.price_schedule = list(price_schedule or [])
        self._cost_metadata_safe = True

    def _get_statistic_id(self, stat_type: str) -> str:
        """Return the formatted statistic ID."""
        return f"{STATISTIC_PREFIX}:{self.ean}_{stat_type}"

    def _cost_currency(self) -> Optional[str]:
        """Return HA currency only when every configured price uses that currency."""
        currency = str(getattr(getattr(self.hass, "config", None), "currency", "")).upper()
        if not self._cost_metadata_safe or not currency or not self.price_schedule:
            return None
        if any(str(period.get("currency", "")).upper() != currency for period in self.price_schedule):
            return None
        return currency

    async def async_migrate_cost_currency_metadata(self) -> int:
        """Label existing cost statistics without changing historical amounts."""
        currency = self._cost_currency()
        if currency is None:
            return 0

        statistic_ids = {
            self._get_statistic_id(key)
            for key in (STATISTIC_COST_VT, STATISTIC_COST_NT, STATISTIC_COST_TOTAL)
        }
        try:
            from homeassistant.components.recorder import get_instance
            from homeassistant.components.recorder.statistics import (
                async_update_statistics_metadata,
                get_metadata,
            )

            instance = get_instance(self.hass)
            metadata = await instance.async_add_executor_job(
                partial(get_metadata, self.hass, statistic_ids=statistic_ids)
            )
            # Preflight every existing stream before scheduling any changes.
            for statistic_id, (_, item) in metadata.items():
                if (
                    statistic_id not in statistic_ids
                    or item.get("source") != DOMAIN
                    or item.get("unit_class") is not None
                    or item.get("unit_of_measurement") not in (None, currency)
                ):
                    _LOGGER.warning(
                        "Cost currency metadata migration skipped for EAN %s: incompatible existing metadata",
                        mask_ean(self.ean),
                    )
                    self._cost_metadata_safe = False
                    return 0
            to_update = [
                statistic_id for statistic_id, (_, item) in metadata.items()
                if item.get("unit_of_measurement") is None
            ]
            for statistic_id in to_update:
                async_update_statistics_metadata(
                    self.hass,
                    statistic_id,
                    new_unit_class=None,
                    new_unit_of_measurement=currency,
                )
            if to_update:
                _LOGGER.info(
                    "Scheduled currency metadata update for %d cost statistics of EAN %s",
                    len(to_update), mask_ean(self.ean),
                )
            return len(to_update)
        except Exception as err:
            self._cost_metadata_safe = False
            _LOGGER.error(
                "Cost currency metadata migration failed for EAN %s: %s",
                mask_ean(self.ean), type(err).__name__,
            )
            return 0

    async def _async_get_baseline_sum(self, statistic_id: str, before_time: datetime) -> float:
        """Fetch cumulative sum from Recorder immediately preceding before_time without 30-day or year 2000 limit."""
        norm_before = _normalize_datetime(before_time) if before_time else None
        try:
            from homeassistant.components.recorder import get_instance
            from homeassistant.components.recorder.statistics import statistics_during_period

            instance = get_instance(self.hass)
            start_search = datetime(1970, 1, 1, tzinfo=timezone.utc)
            end_search = norm_before - timedelta(microseconds=1) if norm_before else None
            stats = await instance.async_add_executor_job(
                statistics_during_period,
                self.hass,
                start_search,
                end_search,
                {statistic_id},
                "hour",
                None,
                {"sum"},
            )
            if stats and statistic_id in stats and stats[statistic_id]:
                last_entry = stats[statistic_id][-1]
                entry_sum = last_entry.get("sum") if isinstance(last_entry, dict) else getattr(last_entry, "sum", None)
                if entry_sum is not None:
                    return float(entry_sum)
            return 0.0
        except ImportError as err:
            _LOGGER.debug(
                "Recorder module not available for baseline query %s before %s: %s",
                statistic_id,
                norm_before,
                err,
            )
            return 0.0
        except Exception as err:
            _LOGGER.error(
                "Chyba při dotazu na baseline statistiky pro %s: %s",
                statistic_id,
                type(err).__name__,
            )
            raise PndStatisticsQueryError(
                f"Chyba při dotazu na baseline statistiky pro {statistic_id}: {type(err).__name__}"
            ) from err

    async def async_get_consumption_since(
        self,
        start_date: datetime,
    ) -> Dict[str, float]:
        """Fetch consumption in kWh since start_date (e.g. billing period start) from Recorder."""
        stat_types = [
            STATISTIC_CONSUMPTION,
            STATISTIC_CONSUMPTION_VT,
            STATISTIC_CONSUMPTION_NT,
            STATISTIC_PRODUCTION,
        ]
        results: Dict[str, float] = {}
        now = datetime.now(timezone.utc)
        for st in stat_types:
            stat_id = self._get_statistic_id(st)
            try:
                latest_sum = await self._async_get_baseline_sum(stat_id, now + timedelta(days=1))
                base_sum = await self._async_get_baseline_sum(stat_id, start_date)
                results[st] = round(max(0.0, latest_sum - base_sum), 4)
            except Exception as err:
                _LOGGER.debug("Could not query consumption since %s for %s: %s", start_date, stat_id, err)
                results[st] = 0.0
        return results

    async def _async_get_existing_statistics(
        self, statistic_id: str, start_time: datetime, end_time: Optional[datetime] = None
    ) -> List[Any]:
        """Fetch existing statistics for given period from Recorder fail-closed."""
        norm_start = _normalize_datetime(start_time)
        norm_end = _normalize_datetime(end_time) if end_time is not None else None
        try:
            from homeassistant.components.recorder import get_instance
            from homeassistant.components.recorder.statistics import statistics_during_period

            instance = get_instance(self.hass)
            stats = await instance.async_add_executor_job(
                statistics_during_period,
                self.hass,
                norm_start,
                norm_end,
                {statistic_id},
                "hour",
                None,
                {"sum", "state"},
            )
            if stats and statistic_id in stats and stats[statistic_id]:
                return list(stats[statistic_id])
            return []
        except ImportError as err:
            _LOGGER.debug(
                "Recorder module not available for existing statistics query %s: %s",
                statistic_id,
                err,
            )
            return []
        except Exception as err:
            _LOGGER.error(
                "Chyba při dotazu na existující statistiky pro %s: %s",
                statistic_id,
                type(err).__name__,
            )
            raise PndStatisticsQueryError(
                f"Chyba při dotazu na existující statistiky pro {statistic_id}: {type(err).__name__}"
            ) from err

    async def async_import(self, parsed_data: ParsedPndData) -> dict:
        """Import all parsed interval records into HA Recorder statistics."""
        summary = {}
        expected = sum(p["+A"]["expected"] // 4 for p in parsed_data.coverage.values())
        intervals = sorted(parsed_data.intervals, key=lambda r: r.start_time)
        masked = mask_ean(self.ean)

        # Definitions of the 4 statistic streams
        stat_configs = [
            (
                STATISTIC_CONSUMPTION,
                f"ČEZ PND Celková spotřeba ({masked})",
                lambda r: r.consumption_kwh,
                lambda r: r.is_valid_consumption,
            ),
            (
                STATISTIC_CONSUMPTION_VT,
                f"ČEZ PND Spotřeba VT ({masked})",
                lambda r: r.consumption_kwh if r.is_vt else 0.0,
                lambda r: r.is_valid_consumption,
            ),
            (
                STATISTIC_CONSUMPTION_NT,
                f"ČEZ PND Spotřeba NT ({masked})",
                lambda r: r.consumption_kwh if not r.is_vt else 0.0,
                lambda r: r.is_valid_consumption,
            ),
            (
                STATISTIC_PRODUCTION,
                f"ČEZ PND Výroba / Dodávka ({masked})",
                lambda r: r.production_kwh,
                lambda r: r.is_valid_production,
            ),
        ]

        for stat_key, stat_name, delta_fn, validity_fn in stat_configs:
            stat_id = self._get_statistic_id(stat_key)
            summary[stat_key] = await self._async_import_single_statistic(
                stat_id, stat_name, intervals, delta_fn, validity_fn=validity_fn
            )

        if self._cost_currency():
            uncovered = [
                record
                for record in intervals
                if record.is_valid_consumption and self._price_period(record) is None
            ]
            if uncovered:
                first_missing = min(record.start_time for record in uncovered)
                _LOGGER.warning(
                    "Cost statistics skipped for %d intervals without a configured price; first missing interval=%s EAN=%s",
                    len(uncovered),
                    first_missing.isoformat(),
                    masked,
                )
            cost_configs = [
                (
                    STATISTIC_COST_VT,
                    f"ČEZ PND Náklady VT ({masked})",
                    True,
                ),
                (
                    STATISTIC_COST_NT,
                    f"ČEZ PND Náklady NT ({masked})",
                    False,
                ),
            ]
            for stat_key, stat_name, is_vt in cost_configs:
                stat_id = self._get_statistic_id(stat_key)
                summary[stat_key] = await self._async_import_single_statistic(
                    stat_id,
                    stat_name,
                    intervals,
                    lambda record, tariff=is_vt: self._interval_cost(record, tariff),
                    validity_fn=lambda record: (
                        record.is_valid_consumption
                        and self._price_period(record) is not None
                    ),
                    unit_class=None,
                    unit_of_measurement=self._cost_currency(),
                    value_label=self._price_currency(),
                )

            # Keep the new stream equal to the two published tariff streams at
            # their four-decimal hourly precision, without changing either one.
            hourly: Dict[datetime, Dict[str, Any]] = {}
            for record in intervals:
                if not record.is_valid_consumption or self._price_period(record) is None:
                    continue
                hour = _normalize_datetime(record.start_time).replace(
                    minute=0, second=0, microsecond=0
                )
                bucket = hourly.setdefault(hour, {"count": 0, "vt": 0.0, "nt": 0.0, "slots": set(), "bad": False})
                slot = _normalize_datetime(record.start_time)
                if (slot in bucket["slots"] or slot.minute not in (0, 15, 30, 45)
                        or slot.second or slot.microsecond or
                        _normalize_datetime(record.end_time)-slot != timedelta(minutes=15)):
                    bucket["bad"] = True
                bucket["slots"].add(slot)
                bucket["count"] += 1
                bucket["vt" if record.is_vt else "nt"] += self._interval_cost(
                    record, record.is_vt
                )
            total_hourly = {
                hour: Decimal(str(round(bucket["vt"], 4)))
                + Decimal(str(round(bucket["nt"], 4)))
                for hour, bucket in hourly.items()
                if bucket["count"] == REQUIRED_INTERVALS_PER_HOUR and not bucket["bad"]
            }
            if total_hourly:
                summary[STATISTIC_COST_TOTAL] = await self._async_import_total_cost_hours(total_hourly)
            else:
                summary[STATISTIC_COST_TOTAL] = dict(complete=0, submitted=0)
        if self._cost_currency() and any(
            period.get("price_production") is not None for period in self.price_schedule
        ):
            summary[STATISTIC_PRODUCTION_COST] = await self._async_import_single_statistic(
                self._get_statistic_id(STATISTIC_PRODUCTION_COST),
                f"ČEZ PND Kompenzace za dodávku ({masked})",
                intervals,
                self._interval_production_cost,
                validity_fn=lambda record: (
                    record.is_valid_production
                    and (period := self._price_period(record)) is not None
                    and period.get("price_production") is not None
                ),
                unit_class=None,
                unit_of_measurement=self._cost_currency(),
                value_label=self._price_currency(),
            )
        for counts in summary.values():
            counts["expected"] = expected or counts["complete"]
            counts["skipped"] = counts["expected"] - counts["complete"]
        return summary

    async def _async_import_total_cost_hours(
        self, hourly_costs: Dict[datetime, Decimal]
    ) -> dict:
        """Import paired hourly costs through the established merge/backfill path."""
        quarters = [
            _CostQuarter(hour + timedelta(minutes=15 * index), float(cost / 4))
            for hour, cost in sorted(hourly_costs.items())
            for index in range(REQUIRED_INTERVALS_PER_HOUR)
        ]
        return await self._async_import_single_statistic(
            self._get_statistic_id(STATISTIC_COST_TOTAL),
            f"ČEZ PND Celkové náklady ({mask_ean(self.ean)})",
            quarters,
            lambda record: record.cost,
            unit_class=None,
            unit_of_measurement=self._cost_currency(),
            value_label=self._price_currency(),
        )

    async def _async_read_cost_hourly_deltas(
        self, statistic_id: str, start_time: datetime, end_time: datetime
    ) -> Dict[datetime, Decimal]:
        """Read source hour deltas, deriving state from sum only when necessary."""
        points = await self._async_get_existing_statistics(statistic_id, start_time, end_time)
        previous_sum = Decimal(str(await self._async_get_baseline_sum(statistic_id, start_time)))
        result: Dict[datetime, Decimal] = {}
        for point in points:
            raw_start = point.get("start") if isinstance(point, dict) else getattr(point, "start", None)
            raw_state = point.get("state") if isinstance(point, dict) else getattr(point, "state", None)
            raw_sum = point.get("sum") if isinstance(point, dict) else getattr(point, "sum", None)
            if raw_start is None:
                raise PndStatisticsError("Cost statistic contains a point without timestamp")
            hour = _normalize_datetime(raw_start)
            if hour.minute or hour.second or hour.microsecond or hour in result:
                raise PndStatisticsError("Cost statistic has an invalid or duplicate hour")
            if raw_state is None and raw_sum is None:
                raise PndStatisticsError("Cost statistic contains a point without value")
            try:
                delta = (
                    Decimal(str(raw_state)) if raw_state is not None
                    else Decimal(str(raw_sum)) - previous_sum
                )
                if raw_sum is not None:
                    previous_sum = Decimal(str(raw_sum))
                else:
                    previous_sum += delta
            except (ArithmeticError, ValueError) as err:
                raise PndStatisticsError("Cost statistic contains an invalid value") from err
            if not delta.is_finite() or delta < 0 or not previous_sum.is_finite():
                raise PndStatisticsError("Cost statistic contains a negative or non-finite value")
            result[hour] = delta
        return result

    async def async_rebuild_total_costs(
        self, start_time: datetime, end_time: datetime, *, dry_run: bool = True
    ) -> Dict[str, Any]:
        """Rebuild total cost from existing VT/NT hours, without estimating gaps."""
        if not self._cost_currency():
            raise ValueError("Cost tracking and a price schedule must be configured")
        if end_time <= start_time:
            raise ValueError("End time must be after start time")
        vt = await self._async_read_cost_hourly_deltas(
            self._get_statistic_id(STATISTIC_COST_VT), start_time, end_time
        )
        nt = await self._async_read_cost_hourly_deltas(
            self._get_statistic_id(STATISTIC_COST_NT), start_time, end_time
        )
        if not vt or not nt:
            raise ValueError("No paired VT/NT cost statistics in the requested period")
        if vt.keys() != nt.keys():
            raise ValueError("VT/NT cost statistics have unpaired hours; no data was written")
        total_hours = {hour: vt[hour] + nt[hour] for hour in vt}
        result = {
            "status": "preview" if dry_run else "completed",
            "currency": self._price_currency(),
            "hours": len(total_hours),
            "total_cost": float(sum(total_hours.values(), Decimal("0"))),
        }
        if not dry_run:
            await self._async_import_total_cost_hours(total_hours)
        return result

    def _interval_cost(self, record: IntervalRecord, is_vt: bool) -> float:
        """Calculate interval cost using the price effective at its timestamp."""
        if record.is_vt != is_vt:
            return 0.0
        period = self._price_period(record)
        if period is None:
            return 0.0
        price_key = "price_vt" if is_vt else "price_nt"
        return float(Decimal(str(record.consumption_kwh)) * Decimal(period[price_key]))

    def _interval_production_cost(self, record: IntervalRecord) -> float:
        """Positive compensation, using the existing effective price schedule."""
        period = self._price_period(record)
        if period is None or period.get("price_production") is None:
            return 0.0
        return float(Decimal(str(record.production_kwh)) * Decimal(period["price_production"]))

    def _price_period(self, record: IntervalRecord) -> Optional[Dict[str, str]]:
        """Resolve a period by the interval's local calendar date."""
        timestamp = record.start_time
        if timestamp.tzinfo is not None:
            from .coverage import ZONE

            timestamp = timestamp.astimezone(ZONE)
        return price_period_for(self.price_schedule, timestamp)

    def _price_currency(self) -> str:
        """Return the single configured schedule currency for safe logging."""
        if not self.price_schedule:
            return "currency units"
        return self.price_schedule[0].get("currency", "currency units")

    async def async_recalculate_costs(
        self, start_time: datetime, end_time: datetime, *, dry_run: bool = False
    ) -> Dict[str, Any]:
        """Recalculate cost statistics from existing VT/NT energy statistics."""
        if not self._cost_currency():
            raise ValueError("Cost tracking and a price schedule must be configured")
        if end_time <= start_time:
            raise ValueError("End time must be after start time")

        streams = (
            (STATISTIC_CONSUMPTION_VT, STATISTIC_COST_VT, True),
            (STATISTIC_CONSUMPTION_NT, STATISTIC_COST_NT, False),
        )
        prepared: list[tuple[str, bool, List[IntervalRecord]]] = []
        uncovered_hours: list[str] = []

        for energy_key, cost_key, is_vt in streams:
            energy_id = self._get_statistic_id(energy_key)
            points = await self._async_get_existing_statistics(
                energy_id, start_time, end_time
            )
            synthetic: List[IntervalRecord] = []
            previous_sum = await self._async_get_baseline_sum(energy_id, start_time)
            for point in points:
                raw_start = point.get("start") if isinstance(point, dict) else getattr(point, "start", None)
                raw_state = point.get("state") if isinstance(point, dict) else getattr(point, "state", None)
                raw_sum = point.get("sum") if isinstance(point, dict) else getattr(point, "sum", None)
                if raw_start is None:
                    continue
                hour = _normalize_datetime(raw_start).replace(minute=0, second=0, microsecond=0)
                if raw_state is None and raw_sum is not None:
                    raw_state = max(0.0, float(raw_sum) - previous_sum)
                if raw_sum is not None:
                    previous_sum = float(raw_sum)
                if raw_state is None:
                    continue
                energy = float(raw_state)
                if energy < -1e-6:
                    raise PndStatisticsError(f"Negative source statistic at {hour.isoformat()}")
                probe = IntervalRecord(
                    start_time=hour,
                    end_time=hour + timedelta(minutes=15),
                    consumption_kwh=max(0.0, energy) / 4,
                    is_vt=is_vt,
                )
                if self._price_period(probe) is None:
                    uncovered_hours.append(hour.isoformat())
                    continue
                for quarter in range(4):
                    interval_start = hour + timedelta(minutes=15 * quarter)
                    synthetic.append(
                        IntervalRecord(
                            start_time=interval_start,
                            end_time=interval_start + timedelta(minutes=15),
                            consumption_kwh=max(0.0, energy) / 4,
                            is_vt=is_vt,
                        )
                    )
            prepared.append((cost_key, is_vt, synthetic))

        if uncovered_hours:
            unique_uncovered = sorted(set(uncovered_hours))
            raise ValueError(
                "Price schedule does not cover all source statistics; first missing hour: "
                f"{unique_uncovered[0]}"
            )

        result: Dict[str, Any] = {
            "status": "preview" if dry_run else "completed",
            "currency": self._price_currency(),
            "hours_vt": len(prepared[0][2]) // 4,
            "hours_nt": len(prepared[1][2]) // 4,
        }
        if dry_run:
            return result

        masked = mask_ean(self.ean)
        for cost_key, is_vt, records in prepared:
            if not records:
                continue
            tariff = "VT" if is_vt else "NT"
            await self._async_import_single_statistic(
                self._get_statistic_id(cost_key),
                f"ČEZ PND Náklady {tariff} ({masked})",
                records,
                lambda record, target=is_vt: self._interval_cost(record, target),
                validity_fn=lambda record: record.is_valid_consumption,
                unit_class=None,
                unit_of_measurement=self._cost_currency(),
                value_label=self._price_currency(),
            )
        return result

    async def _async_import_single_statistic(
        self,
        statistic_id: str,
        name: str,
        intervals: List[IntervalRecord],
        delta_fn: Any,
        validity_fn: Optional[Any] = None,
        unit_class: Optional[str] = "energy",
        unit_of_measurement: Optional[str] = UOM_KWH,
        value_label: str = "kWh",
    ) -> dict:
        """Import single statistic stream with deterministic hourly aggregation, baseline sum, merge, and backfill shift."""
        summary = dict(complete=0, submitted=0)
        if not intervals:
            return summary

        # 1. Deterministic aggregation of valid 15-minute intervals into 1-hour UTC buckets
        hourly_deltas: Dict[datetime, float] = {}
        hourly_interval_counts: Dict[datetime, int] = {}
        seen_slots = set()
        rejected_hours = set()
        for record in intervals:
            # Skip invalid intervals for this specific statistic stream
            if validity_fn is not None and not validity_fn(record):
                _LOGGER.debug(
                    "Skipping invalid interval %s for statistic %s",
                    record.start_time,
                    statistic_id,
                )
                continue

            r_dt = _normalize_datetime(record.start_time)
            hour_dt = r_dt.replace(minute=0, second=0, microsecond=0)
            if (r_dt in seen_slots or r_dt.minute not in (0, 15, 30, 45)
                    or r_dt.second or r_dt.microsecond
                    or (hasattr(record, "end_time") and
                        _normalize_datetime(record.end_time)-r_dt != timedelta(minutes=15))):
                rejected_hours.add(hour_dt)
                continue
            seen_slots.add(r_dt)
            delta = float(delta_fn(record))
            hourly_deltas[hour_dt] = round(hourly_deltas.get(hour_dt, 0.0) + delta, 6)
            hourly_interval_counts[hour_dt] = hourly_interval_counts.get(hour_dt, 0) + 1

        # Completeness policy: omit hours with != 4 valid intervals
        incomplete_hours = [
            h for h, count in hourly_interval_counts.items()
            if count != REQUIRED_INTERVALS_PER_HOUR or h in rejected_hours
        ]
        for h in incomplete_hours:
            _LOGGER.warning(
                "Omitting incomplete hour %s for statistic %s: "
                "got %d valid intervals, required %d",
                h.isoformat(), statistic_id,
                hourly_interval_counts[h], REQUIRED_INTERVALS_PER_HOUR,
            )
            del hourly_deltas[h]

        summary["complete"] = len(hourly_deltas)
        if not hourly_deltas:
            return summary

        sorted_batch_hours = sorted(hourly_deltas.keys())
        min_start_dt = sorted_batch_hours[0]
        max_start_dt = sorted_batch_hours[-1]

        # 2. Recorder's end is exclusive; include the last UTC hour of the batch.
        prev_batch_stats = await self._async_get_existing_statistics(
            statistic_id, min_start_dt, max_start_dt + timedelta(hours=1)
        )

        # 3. Fetch baseline sum strictly preceding this batch window
        base_sum = await self._async_get_baseline_sum(statistic_id, min_start_dt)

        # 4. Build lookup maps for new records and existing points in the window, deriving state if missing
        sorted_existing = []
        for point in prev_batch_stats:
            p_start = point.get("start") if isinstance(point, dict) else getattr(point, "start", None)
            if p_start is None:
                continue
            p_dt = _normalize_datetime(p_start).replace(minute=0, second=0, microsecond=0)
            p_state = point.get("state") if isinstance(point, dict) else getattr(point, "state", None)
            p_sum = point.get("sum") if isinstance(point, dict) else getattr(point, "sum", None)
            sorted_existing.append((p_dt, p_state, p_sum))

        sorted_existing.sort(key=lambda x: x[0])

        existing_deltas: Dict[datetime, float] = {}
        prev_sum_map: Dict[datetime, float] = {}
        running_prev_sum = base_sum

        for p_dt, p_state, p_sum in sorted_existing:
            if p_sum is not None:
                p_sum_f = float(p_sum)
                prev_sum_map[p_dt] = p_sum_f
                if p_state is not None:
                    existing_deltas[p_dt] = float(p_state)
                else:
                    # Derive state from sum delta: sum - running_prev_sum
                    derived_state = max(0.0, p_sum_f - running_prev_sum)
                    existing_deltas[p_dt] = round(derived_state, 6)
                running_prev_sum = p_sum_f
            elif p_state is not None:
                p_state_f = float(p_state)
                existing_deltas[p_dt] = p_state_f
                running_prev_sum += p_state_f
                prev_sum_map[p_dt] = running_prev_sum

        # All distinct hourly timestamps in window in chronological order
        all_timestamps = sorted(set(hourly_deltas.keys()) | set(existing_deltas.keys()))

        stats_payload: List[Dict[str, Any]] = []
        current_sum = base_sum

        for dt in all_timestamps:
            # New batch data takes precedence over existing data for identical hourly timestamp
            if dt in hourly_deltas:
                state_val = hourly_deltas[dt]
            else:
                state_val = existing_deltas[dt]

            current_sum += state_val
            stats_payload.append({
                "start": dt,
                "state": round(state_val, 4),
                "sum": round(current_sum, 4),
            })

        batch_final_sum = current_sum
        batch_delta = current_sum - base_sum

        # 5. Determine delta shift for subsequent points (T > max_start_dt)
        if prev_batch_stats:
            last_prev_entry = prev_batch_stats[-1]
            prev_sum = last_prev_entry.get("sum") if isinstance(last_prev_entry, dict) else getattr(last_prev_entry, "sum", None)
            delta_shift = round(batch_final_sum - (float(prev_sum) if prev_sum is not None else base_sum), 4)
        else:
            delta_shift = round(batch_delta, 4)

        # 6. Fetch subsequent points and shift their sums if delta_shift != 0
        effective_max_dt = all_timestamps[-1] if all_timestamps else max_start_dt
        shifted_subsequent_objects: List[StatisticData] = []
        if abs(delta_shift) > 1e-6:
            subsequent_stats = await self._async_get_existing_statistics(
                statistic_id, effective_max_dt + timedelta(seconds=1), None
            )
            for point in subsequent_stats:
                p_start = point.get("start") if isinstance(point, dict) else getattr(point, "start", None)
                p_state = point.get("state") if isinstance(point, dict) else getattr(point, "state", None)
                p_sum = point.get("sum") if isinstance(point, dict) else getattr(point, "sum", None)
                if p_start is not None and p_sum is not None:
                    p_dt = _normalize_datetime(p_start).replace(minute=0, second=0, microsecond=0)
                    shifted_subsequent_objects.append(
                        StatisticData(
                            start=p_dt,
                            state=p_state,
                            sum=round(float(p_sum) + delta_shift, 4),
                        )
                    )

        statistic_data_objects = [
            StatisticData(
                start=p["start"],
                state=p["state"],
                sum=p["sum"],
            )
            for p in stats_payload
        ]
        statistic_data_objects.extend(shifted_subsequent_objects)

        # 7. Monotonicity and non-negative delta validation
        prev_valid_sum = base_sum
        for obj in statistic_data_objects:
            obj_sum = obj.get("sum") if isinstance(obj, dict) else getattr(obj, "sum", None)
            obj_state = obj.get("state") if isinstance(obj, dict) else getattr(obj, "state", None)
            obj_start = obj.get("start") if isinstance(obj, dict) else getattr(obj, "start", None)

            if obj_state is not None and float(obj_state) < -1e-6:
                raise PndStatisticsMonotonicityError(
                    f"Neplatná záporná hodnota delta ({obj_state}) pro statistiku {statistic_id} v čase {obj_start}"
                )

            if obj_sum is not None:
                obj_sum_f = float(obj_sum)
                if obj_sum_f < prev_valid_sum - 1e-6:
                    raise PndStatisticsMonotonicityError(
                        f"Porušení monotónnosti pro statistiku {statistic_id} v čase {obj_start}: sum {obj_sum_f} < prev_sum {prev_valid_sum}"
                    )
                prev_valid_sum = obj_sum_f

        # 8. Import into HA Recorder via async_add_external_statistics
        try:
            from homeassistant.components.recorder.statistics import async_add_external_statistics

            metadata = StatisticMetaData(
                has_sum=True,
                mean_type=StatisticMeanType.NONE,
                name=name,
                source=DOMAIN,
                statistic_id=statistic_id,
                unit_class=unit_class,
                unit_of_measurement=unit_of_measurement,
            )

            async_add_external_statistics(self.hass, metadata, statistic_data_objects)
            summary["submitted"] = len(hourly_deltas)
            min_t = stats_payload[0]["start"] if stats_payload else None
            max_t = stats_payload[-1]["start"] if stats_payload else None
            min_str = min_t.strftime("%Y-%m-%d %H:%M") if hasattr(min_t, "strftime") else str(min_t)
            max_str = max_t.strftime("%Y-%m-%d %H:%M") if hasattr(max_t, "strftime") else str(max_t)

            _LOGGER.info(
                "Statistiky %s: importováno %d bodů (%d v dávce, %d posunutých následných), okno %s -> %s, delta: %.4f %s, base_sum: %.4f %s -> nová suma: %.4f %s (posun: %.4f %s).",
                statistic_id,
                len(statistic_data_objects),
                len(stats_payload),
                len(shifted_subsequent_objects),
                min_str,
                max_str,
                batch_delta,
                value_label,
                base_sum,
                value_label,
                batch_final_sum,
                value_label,
                delta_shift,
                value_label,
            )

        except (ImportError, AttributeError) as err:
            _LOGGER.debug(
                "HA recorder async_add_external_statistics not loaded (mocked/test mode): %s", err
            )
            if hasattr(self.hass, "async_add_external_statistics") and callable(self.hass.async_add_external_statistics):
                res = self.hass.async_add_external_statistics(statistic_id, stats_payload)
                summary["submitted"] = len(hourly_deltas)
                if asyncio.iscoroutine(res):
                    await res
            elif hasattr(self.hass, "async_import_statistics") and callable(self.hass.async_import_statistics):
                res = self.hass.async_import_statistics(statistic_id, stats_payload)
                summary["submitted"] = len(hourly_deltas)
                if asyncio.iscoroutine(res):
                    await res
        except Exception as err:
            _LOGGER.error(
                "Chyba při volání async_add_external_statistics pro %s: %s",
                statistic_id,
                type(err).__name__,
            )
            raise PndStatisticsError(f"Chyba při importu statistik pro {statistic_id}: {type(err).__name__}") from err
        return summary
