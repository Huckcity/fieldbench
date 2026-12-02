//! Canonical EV-600 unified database, 15-rule STL safety suite, and default FBS/CAPL scripts.

use fb_assert::{AssertionSpec, AssertionSuite, format_fbt_suite};
use fb_core::BusDatabase;

/// Constructs the unified 6-ECU EV-600 database combining the canonical simulation database
/// (`fb_sim::ev600::ev600_database()`) with the rich UDS diagnostic database from
/// `fb_schema::reference::ev600_reference_database().diag` so Schema Studio, Codec,
/// Diagnostics, Restbus/Twin Simulation, and the 15-rule STL safety suite align 100%.
pub fn ev600_unified_database() -> BusDatabase {
    let mut db = fb_sim::ev600::ev600_database();
    let ref_db = fb_schema::reference::ev600_reference_database();
    db.diag = ref_db.diag;
    db.rebuild_node_links();
    db
}

/// Canonical 15-rule STL/MTL temporal safety & bus conformance suite matched 100% to the
/// 6-ECU EV-600 digital twin (`fb_sim::ev600::ev600_database()`).
///
/// Passes 15/15 on `NormalDriveCycle` and `HardBrakingRegen`, while deterministically failing
/// with exact violation intervals & blame on `ThermalOverload` and `FaultedBmsCrc`.
pub fn default_ev600_fbt_suite() -> AssertionSuite {
    AssertionSuite {
        name: "EV-600 Powertrain & Chassis Safety".to_string(),
        description:
            "Fieldbench 15-rule STL/MTL compliance suite for the EV-600 6-ECU CAN-FD digital twin"
                .to_string(),
        assertions: vec![
            AssertionSpec::new(
                "Pack Thermal Ceiling",
                "always (BMS_PackStatus.PackTemp <= 60.0)",
            )
            .with_description("HV battery pack temperature must remain at or below 60.0 degC")
            .with_unit("degC")
            .with_severity("critical"),
            AssertionSpec::new(
                "Thermal Derate Inactive",
                "always (BMS_PackStatus.ThermalDerate == 0)",
            )
            .with_description("BMS thermal torque derating flag must remain inactive during nominal operation")
            .with_unit("flag")
            .with_severity("high"),
            AssertionSpec::new(
                "Cooling Loop & HVIL Integrity",
                "always (VCU_ThermalCmd.CoolingFaultFlag == 0 and VCU_ThermalCmd.HVInterlockOk == 1)",
            )
            .with_description("Thermal cooling loop must report no faults and HV interlock loop must stay closed")
            .with_unit("flag")
            .with_severity("critical"),
            AssertionSpec::new(
                "Pack SoC Operating Window",
                "always (BMS_PackStatus.Soc >= 5.0 and BMS_PackStatus.Soc <= 100.0)",
            )
            .with_description("Battery state of charge must remain within [5%, 100%]")
            .with_unit("%")
            .with_severity("high"),
            AssertionSpec::new(
                "HV Bus Voltage Envelope",
                "always (BMS_PackStatus.PackVoltage >= 500.0 and BMS_PackStatus.PackVoltage <= 720.0)",
            )
            .with_description("600V HV DC bus must remain within 500..720 V operating band")
            .with_unit("V")
            .with_severity("critical"),
            AssertionSpec::new(
                "Cell Voltage Imbalance Guard",
                "always (BMS_PackStatus.MaxCellVoltage - BMS_PackStatus.MinCellVoltage <= 0.15)",
            )
            .with_description("Maximum series cell voltage spread must stay within 150 mV")
            .with_unit("V")
            .with_severity("high"),
            AssertionSpec::new(
                "BMS E2E Integrity",
                "always (Gateway_DiagStatus.BmsE2eErrors == 0)",
            )
            .with_description("Gateway E2E monitor must observe zero BMS_PackStatus CRC/counter errors")
            .with_unit("errors")
            .with_severity("critical"),
            AssertionSpec::new(
                "Zero Active Diagnostic Faults",
                "always (Gateway_Heartbeat.ActiveDtcCount == 0 and Inverter_Status.FaultCode == 0)",
            )
            .with_description("No active gateway DTCs or traction inverter fault codes may be asserted")
            .with_unit("dtcs")
            .with_severity("critical"),
            AssertionSpec::new(
                "Contactor Closed & Isolation OK",
                "always (BMS_PackStatus.ContactorState == 2 and BMS_PackStatus.IsolationOk == 1)",
            )
            .with_description("Main HV contactors must remain closed (2) with healthy chassis isolation")
            .with_unit("state")
            .with_severity("critical"),
            AssertionSpec::new(
                "Brake Light Activation Latency",
                "always (rise(VCU_DriveCmd.BrakePedal > 10.0) -> eventually[0ms, 50ms] (ABS_WheelSpeeds.BrakeLightStatus == 1))",
            )
            .with_description("ABS brake light status must illuminate within 50 ms of brake pedal > 10%")
            .with_unit("bool")
            .with_severity("critical"),
            AssertionSpec::new(
                "Brake Override Torque Cutoff",
                "always (VCU_DriveCmd.BrakePedal > 50.0 -> eventually[0ms, 150ms] (Inverter_Status.TorqueActual <= 5.0))",
            )
            .with_description("Hard braking (>50%) must reduce traction torque to <= 5 Nm within 150 ms")
            .with_unit("Nm")
            .with_severity("critical"),
            AssertionSpec::new(
                "Inverter Motor Speed Limit",
                "always (Inverter_Status.MotorRpm >= -2000.0 and Inverter_Status.MotorRpm <= 14000.0)",
            )
            .with_description("Traction motor speed must stay within [-2000, 14000] RPM")
            .with_unit("rpm")
            .with_severity("high"),
            AssertionSpec::new(
                "CAN0 Bus Load Ceiling",
                "always (bus_load(0) < 70)",
            )
            .with_description("100 ms sliding-window CAN0 bus load must remain strictly under 70%")
            .with_unit("%")
            .with_severity("high"),
            AssertionSpec::new(
                "VCU Command Cycle Jitter",
                "always (cycle_jitter(0x100) < 2ms)",
            )
            .with_description("VCU_DriveCmd (0x100, 10 ms cyclic) inter-frame jitter must stay below 2 ms")
            .with_unit("ms")
            .with_severity("high"),
            AssertionSpec::new(
                "BMS Cycle Period & E2E Alive Continuity",
                "always (cycle_period(0x110) <= 25ms and alive_ok(0x100, \"AliveCounter\") and alive_ok(0x110, \"AliveCounter\")) and frame_present(0x100) and frame_present(0x110) and frame_count(0x100) >= 10",
            )
            .with_description("BMS_PackStatus (0x110) must transmit <= 25 ms with monotonic mod-16 alive counters on 0x100 and 0x110")
            .with_unit("ms")
            .with_severity("critical"),
        ],
    }
}

/// Formatted `.fbt` DSL source for the default EV-600 15-rule safety suite.
pub fn default_ev600_fbt_source() -> String {
    format_fbt_suite(&default_ev600_fbt_suite())
}

/// Default runnable Fieldbench Script (`fbs`) demonstrating reactive bus scripting on EV-600.
pub fn default_ev600_fbs_source() -> String {
    r#"// EV-600 Reactive Telemetry & Safety Watchdog (Fieldbench Script)
let vcu_frames = 0;
let bms_frames = 0;
let heartbeat_seq = 0;

on start {
    log("EV-600 FBS watchdog started");
}

on message VCU_DriveCmd {
    vcu_frames += 1;
}

on message BMS_PackStatus {
    bms_frames += 1;
    let temp = get_signal("BMS_PackStatus.PackTemp");
    assert(temp <= 60.0, "PackTemp exceeded 60 degC ceiling");
}

on timer hb_tick every 100ms {
    heartbeat_seq = (heartbeat_seq + 1) & 15;
    set_msg_dlc(0x310, 8);
    set_msg_byte(0x310, 0, heartbeat_seq);
    set_msg_byte(0x310, 1, vcu_frames & 0xFF);
    set_msg_byte(0x310, 2, bms_frames & 0xFF);
    output(0x310);
}

on stop {
    assert(vcu_frames > 0, "Expected at least one VCU_DriveCmd frame");
    log("Watchdog complete: vcu=" + vcu_frames + " bms=" + bms_frames + " hb=" + heartbeat_seq);
}
"#
    .to_string()
}

/// Default Vector CAPL (`.can`) script demonstrating clean CAPL -> FBS transpilation and execution.
pub fn default_ev600_capl_source() -> String {
    r#"/* EV-600 CAPL Gateway Monitor -> Transpiles directly to sandboxed FBS */
variables {
  msTimer tMonitor;
  int vcuCount = 0;
  int bmsCount = 0;
  message 0x320 msgDiagPing;
}

on start {
  msgDiagPing.dlc = 8;
  setTimer(tMonitor, 100);
  write("EV-600 CAPL monitor initialized");
}

on message VCU_DriveCmd {
  vcuCount++;
}

on message BMS_PackStatus {
  bmsCount++;
}

on timer tMonitor {
  msgDiagPing.byte(0) = vcuCount & 0xFF;
  msgDiagPing.byte(1) = bmsCount & 0xFF;
  output(msgDiagPing);
  setTimer(tMonitor, 100);
}

on stopMeasurement {
  write("CAPL monitor done: vcu=%d bms=%d", vcuCount, bmsCount);
}
"#
    .to_string()
}
