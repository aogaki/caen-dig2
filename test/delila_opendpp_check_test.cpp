/*
 * DELILA patch (2026-12-04): tests for opendpp_check::find_problem.
 *
 * Build and run (no other library needed):
 *   c++ -std=c++17 -Wall -Wextra -Werror -I include test/delila_opendpp_check_test.cpp -o /tmp/opendpp_check_test
 *   /tmp/opendpp_check_test [path/to/agg37413_full.bin]
 *
 * The optional file is the aggregate that made the reader abort on 2026-12-04 (VX2730 SN 52039, AMax FW, 10G UDP),
 * dumped from the core file. Without it the real-data cases are skipped.
 */

#include "endpoints/opendpp_check.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <vector>

using caen::dig2::ep::opendpp_check::find_problem;

namespace {

int failures = 0;

void check(bool ok, const char* what) {
	std::printf("%s  %s\n", ok ? "ok  " : "FAIL", what);
	if (!ok)
		++failures;
}

struct builder {
	std::vector<std::byte> bytes;
	void word(std::uint64_t w) {
		for (int i = 7; i >= 0; --i)
			bytes.push_back(static_cast<std::byte>((w >> (8 * i)) & 0xff));
	}
	// AMax-like hit: w1, w2, two user words, optional waveform
	void hit(unsigned ch, bool waveform, std::uint64_t n_wf_words = 4, std::uint64_t wf_header_extra = 0) {
		word((std::uint64_t{ch} << 56) | 0x000af3ca765aULL);
		word((waveform ? (std::uint64_t{1} << 62) : 0) | 0x7d3);
		word(0x1dce);
		word(std::uint64_t{1} << 63);
		if (waveform) {
			word(n_wf_words | wf_header_extra);
			for (std::uint64_t i = 0; i < n_wf_words; ++i)
				word(0x1f8d1f8b1f921f90ULL);
		}
	}
	// single-word hit (last-word bit set in the first word)
	void single(unsigned ch) {
		word((std::uint64_t{1} << 63) | (std::uint64_t{ch} << 56) | 0x123456789aULL);
	}
	const std::byte* begin() const { return bytes.data(); }
	const std::byte* end() const { return bytes.data() + bytes.size(); }
};

void synthetic_cases() {
	{
		builder b;
		b.hit(3, true);
		b.hit(31, false);
		b.single(7);
		b.hit(0, true, 512);
		check(!find_problem(b.begin(), b.end(), 32).has_value(), "clean hits end exactly at the aggregate end");
	}
	{
		builder b;
		check(!find_problem(b.begin(), b.end(), 32).has_value(), "empty hit list is fine");
	}
	{
		builder b;
		b.hit(3, true);
		b.hit(4, true);
		const auto cut = b.end() - 8; // last waveform word missing
		const auto pr = find_problem(b.begin(), cut, 32);
		check(pr.has_value() && pr->offset == 72, "truncated waveform is reported at the start of its hit");
	}
	{
		builder b;
		b.hit(3, false);
		b.hit(4, false);
		const auto pr = find_problem(b.begin(), b.end() - 8, 32); // last user word missing
		check(pr.has_value() && pr->offset == 32, "truncated user words are reported");
	}
	{
		builder b;
		b.hit(3, true);
		b.hit(35, true);
		const auto pr = find_problem(b.begin(), b.end(), 32);
		check(pr.has_value() && pr->offset == 72, "channel >= number of channels is reported");
		check(!find_problem(b.begin(), b.end(), 64).has_value(), "channel 35 is fine on a 64-channel board");
	}
	{
		builder b;
		b.hit(3, true, 4, std::uint64_t{1} << 20);
		const auto pr = find_problem(b.begin(), b.end(), 32);
		check(pr.has_value() && pr->offset == 0, "reserved bits in the waveform header are reported");
	}
	{
		builder b;
		b.hit(3, true, 4, std::uint64_t{1} << 63);
		check(!find_problem(b.begin(), b.end(), 32).has_value(), "truncated flag (bit 63) in the waveform header is allowed");
	}
	{
		builder b;
		b.hit(3, true);
		b.word(0x0100000000000000ULL); // a 1-word tail that starts a hit but has no second word
		const auto pr = find_problem(b.begin(), b.end(), 32);
		check(pr.has_value() && pr->offset == 72, "hit cut after its first word is reported");
	}
}

void real_data_case(const char* path) {
	std::ifstream f(path, std::ios::binary);
	if (!f) {
		std::printf("FAIL  cannot open %s\n", path);
		++failures;
		return;
	}
	const std::vector<char> raw((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
	const auto data = reinterpret_cast<const std::byte*>(raw.data());
	constexpr std::size_t aggregate_size = 1961624; // n_words 245203 in the aggregate header
	constexpr std::size_t first_hit = 8;            // after the 1-word aggregate header
	constexpr std::size_t clean_end = 359000;       // hits 0..188 are clean
	check(raw.size() >= aggregate_size, "dump holds the whole aggregate");
	check(!find_problem(data + first_hit, data + clean_end, 32).has_value(), "real data: the clean first 189 hits pass");
	const auto pr = find_problem(data + first_hit, data + aggregate_size, 32);
	// hit 190 starts at byte 363136 of the buffer = 363128 from the first hit; its channel reads 35
	check(pr.has_value() && pr->offset == 363128, "real data: the scrambled aggregate is caught at hit 190");
	const auto pr64 = find_problem(data + first_hit, data + aggregate_size, 128);
	check(pr64.has_value(), "real data: caught even without the channel check");
}

} // unnamed namespace

int main(int argc, char** argv) {
	synthetic_cases();
	if (argc > 1)
		real_data_case(argv[1]);
	else
		std::printf("skip  real-data cases (no dump file given)\n");
	std::printf("%d failure(s)\n", failures);
	return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
