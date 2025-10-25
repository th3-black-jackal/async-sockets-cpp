import os
import sys
import time
import json
import struct
import subprocess
from typing import List, Dict, Any
from dataclasses import dataclass
from gpt4all import GPT4All
from load_config import load_config

@dataclass
class FuzzingResult:
    test_case: bytes
    code_coverage: int
    crashes_found: int
    execution_time: float

class AIPoweredFuzzer:
    def __init__(self, model_name: str, model_path: str, target_binary: str):
        self.model = GPT4All(model_name=model_name, model_path=model_path, device="cpu", n_threads=min(16, os.cpu_count() or 12), n_ctx=2048)
        self.target_binary = target_binary
        self.results = []
        self.iteration = 0
        
        # Create directories
        os.makedirs("corpus", exist_ok=True)
        os.makedirs("crashes", exist_ok=True)
        os.makedirs("coverage", exist_ok=True)
    
    def generate_advanced_test_cases(self, prompt_type: str) -> List[bytes]:
        """Generate test cases using Llama 3.1 based on different strategies"""
        
        prompts = json.load("prompts.json")
        prompt = prompts.get(prompt_type, prompts["buffer_overflow"])
        
        with self.model.chat_session():
            response = self.model.generate(
                prompt,
                temp=0.4,  # Lower temperature for consistent quality
                top_k=40,
                max_tokens=1024
            )
        
        return self.parse_ai_test_cases(response)
    
    def parse_ai_test_cases(self, response: str) -> List[bytes]:
        """Parse AI response and extract test cases"""
        test_cases = []
        
        lines = response.split('\n')
        for line in lines:
            line = line.strip()
            
            # Try to extract hex patterns
            if '[' in line and ']' in line:
                hex_part = line.split('[')[1].split(']')[0]
                hex_bytes = hex_part.replace('0x', '').replace(',', ' ').split()
                if len(hex_bytes) == 4:
                    try:
                        test_case = bytes([int(h, 16) for h in hex_bytes])
                        test_cases.append(test_case)
                        continue
                    except:
                        pass
            
            # Try to extract IP addresses
            ip_match = self.extract_ip_address(line)
            if ip_match:
                test_cases.append(ip_match)
        
        return test_cases
    
    def extract_ip_address(self, text: str) -> bytes:
        """Extract IP address from text and convert to bytes"""
        import re
        ip_pattern = r'\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b'
        match = re.search(ip_pattern, text)
        
        if match:
            try:
                octets = [int(match.group(i)) for i in range(1, 5)]
                if all(0 <= octet <= 255 for octet in octets):
                    return bytes(octets)
            except:
                pass
        return None
    
    def run_fuzzing_iteration(self, test_cases: List[bytes]) -> List[FuzzingResult]:
        """Execute test cases and collect results"""
        results = []
        
        for test_case in test_cases:
            start_time = time.time()
            
            # Run the test case through libFuzzer
            crash_found = self.execute_test_case(test_case)
            
            # Measure code coverage (simplified - in practice use sanitizer coverage)
            coverage = self.estimate_coverage(test_case)
            
            result = FuzzingResult(
                test_case=test_case,
                code_coverage=coverage,
                crashes_found=1 if crash_found else 0,
                execution_time=time.time() - start_time
            )
            
            results.append(result)
            
            if crash_found:
                self.save_crash(test_case)
        
        return results
    
    def execute_test_case(self, test_case: bytes) -> bool:
        """Execute a single test case and check for crashes"""
        try:
            # Write test case to temporary file
            with open("temp_test_case", "wb") as f:
                f.write(test_case)
            
            # Run with libFuzzer (simplified)
            result = subprocess.run(
                [self.target_binary, "temp_test_case"],
                timeout=5,
                capture_output=True
            )
            
            # Check for crash (non-zero exit code or sanitizer errors)
            return result.returncode != 0 or any(
                error in result.stderr.decode('utf-8', errors='ignore')
                for error in ['ERROR', 'Sanitizer', 'Segmentation fault']
            )
            
        except subprocess.TimeoutExpired:
            return False
        except Exception as e:
            print(f"Execution error: {e}")
            return False
    
    def estimate_coverage(self, test_case: bytes) -> int:
        """Estimate code coverage (simplified - use real coverage tools in production)"""
        # This is a simplified metric - in practice, use sanitizer coverage
        unique_bytes = len(set(test_case))
        special_values = sum(1 for byte in test_case if byte in [0, 255, 127])
        return unique_bytes + special_values
    
    def save_crash(self, test_case: bytes):
        """Save crashing test case"""
        crash_id = f"crash_{int(time.time())}_{self.iteration}"
        with open(f"crashes/{crash_id}", "wb") as f:
            f.write(test_case)
        print(f"💥 Crash saved: {crash_id}")
    
    def analyze_results_and_adapt(self, results: List[FuzzingResult]) -> str:
        """Use AI to analyze fuzzing results and adapt strategy"""
        
        summary = self.create_results_summary(results)
        
        analysis_prompt = f"""
Fuzzing Results Analysis:
{summary}

Based on these results, recommend the next fuzzing strategy:
1. Buffer overflow focus - if memory issues detected
2. Integer issues focus - if numerical problems found  
3. Logic errors focus - if functional bugs detected
4. Coverage optimization - if coverage is low
5. Mixed approach - for balanced testing

Also suggest specific test case patterns that might uncover new bugs.
Return only the strategy name and 2-3 key insights.
"""
        
        with self.model.chat_session():
            response = self.model.generate(
                analysis_prompt,
                temp=0.3,
                max_tokens=512
            )
        
        return response
    
    def create_results_summary(self, results: List[FuzzingResult]) -> str:
        """Create summary of fuzzing results for AI analysis"""
        total_cases = len(results)
        crashes = sum(1 for r in results if r.crashes_found > 0)
        avg_coverage = sum(r.code_coverage for r in results) / total_cases if total_cases > 0 else 0
        avg_time = sum(r.execution_time for r in results) / total_cases if total_cases > 0 else 0
        
        # Analyze test case patterns
        byte_distribution = {}
        for result in results:
            for byte in result.test_case:
                byte_distribution[byte] = byte_distribution.get(byte, 0) + 1
        
        common_bytes = sorted(byte_distribution.items(), key=lambda x: x[1], reverse=True)[:5]
        
        return f"""
Iteration: {self.iteration}
Total Test Cases: {total_cases}
Crashes Found: {crashes}
Average Coverage Score: {avg_coverage:.2f}
Average Execution Time: {avg_time:.3f}s
Most Common Byte Values: {common_bytes}
"""
    
    def save_corpus(self, test_cases: List[bytes]):
        """Save test cases to corpus"""
        corpus_file = f"corpus/iteration_{self.iteration}.bin"
        with open(corpus_file, "wb") as f:
            for test_case in test_cases:
                f.write(test_case)
    
    def run_complete_pipeline(self, iterations: int = 10):
        """Run the complete AI-powered fuzzing pipeline"""
        
        print("🚀 Starting AI-Powered Fuzzing Pipeline")
        print(f"Target: {self.target_binary}")
        print(f"Model: Llama 3.1 8B")
        print("=" * 50)
        
        strategies = ["buffer_overflow", "integer_issues", "logic_errors", "coverage_optimization"]
        current_strategy = 0
        
        for iteration in range(iterations):
            self.iteration = iteration
            print(f"\n🔄 Iteration {iteration + 1}/{iterations}")
            print(f"Strategy: {strategies[current_strategy]}")
            
            # 1. Generate test cases with AI
            print("🤖 Generating test cases with AI...")
            test_cases = self.generate_advanced_test_cases(strategies[current_strategy])
            print(f"Generated {len(test_cases)} test cases")
            
            # 2. Execute fuzzing iteration
            print("⚡ Executing test cases...")
            results = self.run_fuzzing_iteration(test_cases)
            
            # 3. Save results
            self.save_corpus(test_cases)
            
            # 4. AI analysis and strategy adaptation
            print("📊 Analyzing results with AI...")
            analysis = self.analyze_results_and_adapt(results)
            print(f"AI Analysis: {analysis}")
            
            # 5. Adapt strategy based on results
            crashes_found = sum(r.crashes_found for r in results)
            if crashes_found > 0:
                # Stay on current strategy if it's finding crashes
                print("🎯 Strategy effective - continuing...")
            else:
                # Rotate strategy
                current_strategy = (current_strategy + 1) % len(strategies)
                print(f"🔄 Rotating to strategy: {strategies[current_strategy]}")
            
            # 6. Progress reporting
            total_crashes = len([f for f in os.listdir('crashes') if f.startswith('crash_')])
            print(f"📈 Progress: {total_crashes} total crashes found")
            
            # Optional: Sleep between iterations to avoid resource exhaustion
            time.sleep(2)
        
        print("\n✅ Fuzzing pipeline completed!")
        self.generate_final_report()
    
    def generate_final_report(self):
        """Generate final fuzzing report"""
        crashes = [f for f in os.listdir('crashes') if f.startswith('crash_')]
        corpus_files = [f for f in os.listdir('corpus') if f.startswith('iteration_')]
        
        report = f"""
📊 FINAL FUZZING REPORT
=======================
Target Binary: {self.target_binary}
AI Model: Llama 3.1 8B
Total Iterations: {self.iteration + 1}
Total Crashes Found: {len(crashes)}
Corpus Size: {len(corpus_files)} files

CRASHES FOUND:
{chr(10).join(f'  - {crash}' for crash in crashes)}

NEXT STEPS:
1. Analyze crashes in crashes/ directory
2. Use corpus/ files for continued fuzzing
3. Triage crashes for exploitable vulnerabilities
"""
        
        print(report)
        with open("fuzzing_report.txt", "w") as f:
            f.write(report)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python fuzzing_pipeline.py <config_file_path>")
        sys.exit(1)

    try:
        config = load_config(sys.argv[1], required_keys)
    except FileNotFoundError:
        print(f"Error: Configuration file not found at {config_path}")
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"Error reading JSON file: {e}")
        sys.exit(1)
    except ValueError as e:
        print(f"Configuration error: {e}")
        sys.exit(1)                              
    if not os.path.exists(MODEL_PATH):
        print(f"❌ Model not found at {MODEL_PATH}")
        print("Please update MODEL_PATH with the correct path to your Llama 3.1 8B model")
        sys.exit(1)  
    
    fuzzer = AIPoweredFuzzer(model_name=model.get("model_name"), model_path=model.get("model_path"), target_binary="./fuzzer_target")
    fuzzer.run_complete_pipeline(iterations=5)  # Start with 5 iterations
    