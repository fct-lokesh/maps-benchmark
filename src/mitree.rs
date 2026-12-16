use std::{
    collections::HashMap,
    fs::File,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

// use crate::{dsl_parser_v4::DslRuleV4, utils::regex_manager::RegexHolder};

#[derive(Debug, Deserialize)]
pub struct StixBundle {
    pub objects: Vec<StixObject>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct StixObject {
    #[serde(rename = "type")]
    pub object_type: String,

    #[serde(default)]
    pub name: Option<String>,

    #[serde(default)]
    pub x_mitre_shortname: Option<String>,

    #[serde(default)]
    pub kill_chain_phases: Vec<KillChainPhase>,

    #[serde(default)]
    pub external_references: Vec<ExternalReference>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct KillChainPhase {
    pub kill_chain_name: String,
    pub phase_name: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct ExternalReference {
    #[serde(default)]
    pub source_name: Option<String>,

    #[serde(default)]
    pub external_id: Option<String>,
}

// ============================================================================
// Internal MITRE structures
// ============================================================================

#[derive(Debug, Clone)]
pub struct MitreTechnique {
    pub external_id: String,
    pub name: Option<String>,
    pub count: usize,
}

#[derive(Debug, Clone)]
pub struct MitreTactic {
    pub external_id: String,
    pub name: String,
    pub short_name: String,

    pub total_techniques: usize,
    pub covered_techniques: usize,
    pub gap_techniques: usize,
    pub coverage_percent: f64,

    pub techniques: Vec<MitreTechnique>,
}

// ============================================================================
// DTO
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct MitreCoverageDto {
    pub total_rules: usize,
    pub total_techniques: usize,
    pub covered_techniques: usize,
    pub gap_techniques: usize,
    pub coverage_percent: f64,

    pub tactics: Vec<MitreTacticDto>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MitreTacticDto {
    pub id: String,
    pub name: String,

    pub total_techniques: usize,
    pub covered_techniques: usize,
    pub gap_techniques: usize,
    pub coverage_percent: f64,

    pub techniques: Vec<MitreTechniqueDto>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MitreTechniqueDto {
    pub id: String,
    pub name: Option<String>,
    pub rule_count: usize,
    pub covered: bool,
}

// ============================================================================
// Reverse lookup
// ============================================================================

#[derive(Debug, Clone)]
struct TechniqueRef {
    tactic_id: String,
    technique_index: usize,
}

// ============================================================================
// Holder
// ============================================================================

#[derive(Debug, Serialize)]
pub struct MitreObjectHolder {
    #[serde(skip)]
    pub file_path: PathBuf,

    /// Internal MITRE structure.
    #[serde(skip)]
    pub tactics: HashMap<String, MitreTactic>,

    /// T1059 ->
    ///     TA0002 / technique index
    ///
    /// Used to avoid scanning all tactics when updating counts.
    #[serde(skip)]
    technique_index: HashMap<String, Vec<TechniqueRef>>,

    // ------------------------------------------------------------------------
    // Internal aggregate counters
    // ------------------------------------------------------------------------
    pub total_rules: usize,
    pub total_techniques: usize,
    pub covered_techniques: usize,
    pub gap_techniques: usize,
    pub coverage_percent: f64,

    // ------------------------------------------------------------------------
    // Dashboard DTO
    // ------------------------------------------------------------------------
    pub dto: MitreCoverageDto,
}

impl MitreObjectHolder {
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self, Box<dyn std::error::Error>> {
        let file_path = path.as_ref().to_path_buf();

        let file = File::open(&file_path)?;

        let bundle: StixBundle = serde_json::from_reader(file)?;

        let (tactics, technique_index) = Self::build_tactic_map(&bundle.objects);

        let total_techniques = technique_index.len();

        let mut holder = Self {
            file_path,
            tactics,
            technique_index,

            total_rules: 0,
            total_techniques,
            covered_techniques: 0,
            gap_techniques: total_techniques,
            coverage_percent: 0.0,

            dto: MitreCoverageDto {
                total_rules: 0,
                total_techniques,
                covered_techniques: 0,
                gap_techniques: total_techniques,
                coverage_percent: 0.0,
                tactics: Vec::new(),
            },
        };

        holder.build_dto();

        Ok(holder)
    }

    fn build_tactic_map(
        objects: &[StixObject],
    ) -> (
        HashMap<String, MitreTactic>,
        HashMap<String, Vec<TechniqueRef>>,
    ) {
        let mut tactics: HashMap<String, MitreTactic> = HashMap::new();

        // --------------------------------------------------------------------
        // Collect tactics
        // --------------------------------------------------------------------

        for object in objects {
            if object.object_type != "x-mitre-tactic" {
                continue;
            }

            let Some(external_id) = get_mitre_external_id(object) else {
                continue;
            };

            let Some(name) = object.name.clone() else {
                continue;
            };

            let Some(short_name) = object.x_mitre_shortname.clone() else {
                continue;
            };

            tactics.insert(
                external_id.clone(),
                MitreTactic {
                    external_id,
                    name,
                    short_name,
                    total_techniques: 0,
                    covered_techniques: 0,
                    gap_techniques: 0,
                    coverage_percent: 0.0,
                    techniques: Vec::new(),
                },
            );
        }

        // --------------------------------------------------------------------
        // short_name -> tactic ID
        // --------------------------------------------------------------------

        let mut tactic_by_short_name: HashMap<String, String> = HashMap::new();

        for tactic in tactics.values() {
            tactic_by_short_name.insert(tactic.short_name.clone(), tactic.external_id.clone());
        }

        // --------------------------------------------------------------------
        // Collect techniques
        // --------------------------------------------------------------------

        let mut technique_index: HashMap<String, Vec<TechniqueRef>> = HashMap::new();

        for object in objects {
            if object.object_type != "attack-pattern" {
                continue;
            }

            let Some(external_id) = get_mitre_external_id(object) else {
                continue;
            };

            for phase in &object.kill_chain_phases {
                if phase.kill_chain_name != "mitre-attack" {
                    continue;
                }

                let Some(tactic_id) = tactic_by_short_name.get(&phase.phase_name) else {
                    continue;
                };

                let Some(tactic) = tactics.get_mut(tactic_id) else {
                    continue;
                };

                // Avoid duplicate insertion into the same tactic.
                let already_exists = tactic
                    .techniques
                    .iter()
                    .any(|technique| technique.external_id == external_id);

                if already_exists {
                    continue;
                }

                let technique_index_in_tactic = tactic.techniques.len();

                tactic.techniques.push(MitreTechnique {
                    external_id: external_id.clone(),
                    name: object.name.clone(),
                    count: 0,
                });

                technique_index
                    .entry(external_id.clone())
                    .or_default()
                    .push(TechniqueRef {
                        tactic_id: tactic_id.clone(),
                        technique_index: technique_index_in_tactic,
                    });
            }
        }

        // --------------------------------------------------------------------
        // Initialize tactic statistics
        // --------------------------------------------------------------------

        for tactic in tactics.values_mut() {
            tactic.total_techniques = tactic.techniques.len();
            tactic.covered_techniques = 0;
            tactic.gap_techniques = tactic.total_techniques;
            tactic.coverage_percent = 0.0;
        }

        (tactics, technique_index)
    }

    // =========================================================================
    // DTO
    // =========================================================================

    fn build_dto(&mut self) {
        let mut tactics = Vec::with_capacity(self.tactics.len());

        for tactic in self.tactics.values() {
            let techniques = tactic
                .techniques
                .iter()
                .map(|technique| MitreTechniqueDto {
                    id: technique.external_id.clone(),
                    name: technique.name.clone(),
                    rule_count: technique.count,
                    covered: technique.count > 0,
                })
                .collect();

            tactics.push(MitreTacticDto {
                id: tactic.external_id.clone(),
                name: tactic.name.clone(),
                total_techniques: tactic.total_techniques,
                covered_techniques: tactic.covered_techniques,
                gap_techniques: tactic.gap_techniques,
                coverage_percent: tactic.coverage_percent,
                techniques,
            });
        }

        tactics.sort_by(|a, b| a.id.cmp(&b.id));

        self.dto = MitreCoverageDto {
            total_rules: self.total_rules,
            total_techniques: self.total_techniques,
            covered_techniques: self.covered_techniques,
            gap_techniques: self.gap_techniques,
            coverage_percent: self.coverage_percent,
            tactics,
        };
    }

    // =========================================================================
    // Count updating
    // =========================================================================

    pub fn add_count(&mut self, technique_id: &str) {
        self.add_count_by(technique_id, 1);
    }

    pub fn add_count_by(&mut self, technique_id: &str, count: usize) {
        if count == 0 {
            return;
        }

        let Some(refs) = self.technique_index.get(technique_id).cloned() else {
            return;
        };

        if refs.is_empty() {
            return;
        }

        // --------------------------------------------------------------------
        // Determine whether this technique was previously uncovered.
        //
        // A technique can belong to multiple tactics, so we only increment
        // the GLOBAL covered count once.
        // --------------------------------------------------------------------

        let mut was_uncovered = true;

        if let Some(first_ref) = refs.first() {
            if let Some(tactic) = self.tactics.get(&first_ref.tactic_id) {
                if let Some(technique) = tactic.techniques.get(first_ref.technique_index) {
                    was_uncovered = technique.count == 0;
                }
            }
        }

        // --------------------------------------------------------------------
        // Update internal MITRE structure.
        // --------------------------------------------------------------------

        for technique_ref in &refs {
            let Some(tactic) = self.tactics.get_mut(&technique_ref.tactic_id) else {
                continue;
            };

            let Some(technique) = tactic.techniques.get_mut(technique_ref.technique_index) else {
                continue;
            };

            let technique_was_uncovered = technique.count == 0;

            technique.count += count;

            if technique_was_uncovered {
                tactic.covered_techniques += 1;
            }

            tactic.gap_techniques = tactic
                .total_techniques
                .saturating_sub(tactic.covered_techniques);

            tactic.coverage_percent = if tactic.total_techniques == 0 {
                0.0
            } else {
                tactic.covered_techniques as f64 / tactic.total_techniques as f64 * 100.0
            };
        }

        // --------------------------------------------------------------------
        // Update global statistics.
        // --------------------------------------------------------------------

        if was_uncovered {
            self.covered_techniques += 1;
        }

        self.gap_techniques = self
            .total_techniques
            .saturating_sub(self.covered_techniques);

        self.coverage_percent = if self.total_techniques == 0 {
            0.0
        } else {
            self.covered_techniques as f64 / self.total_techniques as f64 * 100.0
        };

        // --------------------------------------------------------------------
        // Keep DTO synchronized with the updated technique(s).
        // --------------------------------------------------------------------

        self.update_dto_for_technique(technique_id);
    }

    fn update_dto_for_technique(&mut self, technique_id: &str) {
        // Find all tactic/technique locations first.
        let Some(refs) = self.technique_index.get(technique_id).cloned() else {
            return;
        };

        for technique_ref in refs {
            let Some(tactic) = self.tactics.get(&technique_ref.tactic_id) else {
                continue;
            };

            let Some(technique) = tactic.techniques.get(technique_ref.technique_index) else {
                continue;
            };

            let tactic_id = &tactic.external_id;

            let Some(dto_tactic) = self
                .dto
                .tactics
                .iter_mut()
                .find(|item| item.id == *tactic_id)
            else {
                continue;
            };

            dto_tactic.total_techniques = tactic.total_techniques;

            dto_tactic.covered_techniques = tactic.covered_techniques;

            dto_tactic.gap_techniques = tactic.gap_techniques;

            dto_tactic.coverage_percent = tactic.coverage_percent;

            if let Some(dto_technique) = dto_tactic
                .techniques
                .iter_mut()
                .find(|item| item.id == technique.external_id)
            {
                dto_technique.rule_count = technique.count;

                dto_technique.covered = technique.count > 0;
            }
        }

        self.dto.total_rules = self.total_rules;
        self.dto.total_techniques = self.total_techniques;
        self.dto.covered_techniques = self.covered_techniques;
        self.dto.gap_techniques = self.gap_techniques;
        self.dto.coverage_percent = self.coverage_percent;
    }

    // =========================================================================
    // Rule processing
    // =========================================================================

    // pub fn update_by_rules(&mut self, rules: &[Vec<DslRuleV4<RegexHolder>>]) {
    //     self.reset_counts();

    //     for level in rules {
    //         self.total_rules += level.len();

    //         for rule in level {
    //             for technique_id in &rule.mitre_str_slice {
    //                 self.add_count(technique_id);
    //             }
    //         }
    //     }

    //     self.dto.total_rules = self.total_rules;
    // }

    fn reset_counts(&mut self) {
        self.total_rules = 0;
        self.covered_techniques = 0;
        self.gap_techniques = self.total_techniques;
        self.coverage_percent = 0.0;

        for tactic in self.tactics.values_mut() {
            tactic.covered_techniques = 0;
            tactic.gap_techniques = tactic.total_techniques;
            tactic.coverage_percent = 0.0;

            for technique in &mut tactic.techniques {
                technique.count = 0;
            }
        }

        self.dto.total_rules = 0;
        self.dto.total_techniques = self.total_techniques;
        self.dto.covered_techniques = 0;
        self.dto.gap_techniques = self.total_techniques;
        self.dto.coverage_percent = 0.0;

        for tactic in &mut self.dto.tactics {
            tactic.covered_techniques = 0;
            tactic.gap_techniques = tactic.total_techniques;
            tactic.coverage_percent = 0.0;

            for technique in &mut tactic.techniques {
                technique.rule_count = 0;
                technique.covered = false;
            }
        }
    }
}

// ============================================================================
// MITRE external ID
// ============================================================================

fn get_mitre_external_id(object: &StixObject) -> Option<String> {
    for reference in &object.external_references {
        if reference.source_name.as_deref() != Some("mitre-attack") {
            continue;
        }

        let Some(external_id) = &reference.external_id else {
            continue;
        };

        if external_id.is_empty() {
            continue;
        }

        return Some(external_id.clone());
    }

    None
}
