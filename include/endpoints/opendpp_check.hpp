/******************************************************************************
*
*	DELILA patch to the CAEN Dig2 Library (2026-12-04)
*
*	SPDX-License-Identifier: LGPL-3.0-or-later
*
***************************************************************************//*!
*
*	\file		opendpp_check.hpp
*	\brief		Structure check of the hits of an OpenDPP aggregate.
*
*	opendpp::decode walks the hits of an aggregate and asserts at the end that
*	the walk landed exactly on the aggregate end; a failed assertion aborts the
*	whole process. On 2026-12-04 a VX2730 with the AMax firmware sent an
*	aggregate whose second part held two hit streams interleaved in 80-byte
*	blocks, and the reader process died. This check walks the same structure
*	first, reading only the header words and skipping waveform samples, so that
*	the caller can drop such an aggregate instead.
*
*	Self-contained on purpose (no library headers), so that a test can include
*	it alone. opendpp.cpp static_asserts that the bit positions below match
*	opendpp::hit_evt::s.
*
******************************************************************************/

#ifndef CAEN_INCLUDE_ENDPOINTS_OPENDPP_CHECK_HPP_
#define CAEN_INCLUDE_ENDPOINTS_OPENDPP_CHECK_HPP_

#include <cstddef>
#include <cstdint>
#include <optional>

namespace caen {

namespace dig2 {

namespace ep {

namespace opendpp_check {

inline constexpr std::size_t word_size{8};

// every word: bit 63 = last word of the hit
inline constexpr unsigned last_word_bit{63};
// 1st word: bits 62..56 = channel
inline constexpr unsigned channel_shift{56};
inline constexpr std::uint64_t channel_mask{0x7f};
// 2nd word: bit 62 = hit has a waveform
inline constexpr unsigned has_waveform_bit{62};
// waveform header word: bits 11..0 = number of waveform words, bits 62..12 reserved, bit 63 = truncated
inline constexpr std::uint64_t waveform_n_words_mask{0xfff};
inline constexpr unsigned waveform_reserved_shift{12};
inline constexpr std::uint64_t waveform_reserved_mask{(std::uint64_t{1} << 51) - 1};

struct problem {
	std::size_t offset; //!< bytes from the first hit word to the start of the hit that failed
	const char* reason;
};

namespace detail {

inline std::uint64_t load_big_endian(const std::byte* p) noexcept {
	std::uint64_t w{};
	for (std::size_t i = 0; i < word_size; ++i)
		w = (w << 8) | std::to_integer<std::uint64_t>(p[i]);
	return w;
}

} // namespace detail

/*!
 * Walk the hits in [p, p_end) the way opendpp::decode does.
 * \return the first problem, or std::nullopt if the hits end exactly at p_end
 */
inline std::optional<problem> find_problem(const std::byte* p, const std::byte* p_end, std::size_t n_channels) noexcept {

	const auto p_begin = p;

	const auto words_left = [&p, p_end] { return static_cast<std::size_t>(p_end - p) / word_size; };

	const auto next_word = [&p] {
		const auto w = detail::load_big_endian(p);
		p += word_size;
		return w;
	};

	const auto is_last = [](std::uint64_t w) { return ((w >> last_word_bit) & 1) != 0; };

	while (p < p_end) {

		const auto hit_offset = static_cast<std::size_t>(p - p_begin);
		const auto fail = [hit_offset](const char* reason) { return std::optional<problem>{problem{hit_offset, reason}}; };

		if (words_left() < 1)
			return fail("partial word at the aggregate end");

		auto word = next_word();

		if (((word >> channel_shift) & channel_mask) >= n_channels)
			return fail("channel out of range");

		auto has_waveform = false;

		if (!is_last(word)) {

			if (words_left() < 1)
				return fail("hit cut after its first word");

			word = next_word();
			has_waveform = ((word >> has_waveform_bit) & 1) != 0;

			while (!is_last(word)) {
				if (words_left() < 1)
					return fail("user words run past the aggregate end");
				word = next_word();
			}
		}

		if (has_waveform) {

			if (words_left() < 1)
				return fail("waveform header past the aggregate end");

			word = next_word();

			if (((word >> waveform_reserved_shift) & waveform_reserved_mask) != 0)
				return fail("reserved bits set in the waveform header");

			const auto n_words = static_cast<std::size_t>(word & waveform_n_words_mask);

			if (words_left() < n_words)
				return fail("waveform runs past the aggregate end");

			p += n_words * word_size;
		}
	}

	return std::nullopt;
}

} // namespace opendpp_check

} // namespace ep

} // namespace dig2

} // namespace caen

#endif /* CAEN_INCLUDE_ENDPOINTS_OPENDPP_CHECK_HPP_ */
